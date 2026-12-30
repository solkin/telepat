package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"telepat/coordinator/internal/admin"
	"telepat/coordinator/internal/config"
	"telepat/coordinator/internal/geoip"
	"telepat/coordinator/internal/hub"
	"telepat/coordinator/internal/stats"
	"telepat/coordinator/internal/store"
	"telepat/coordinator/internal/stun"
)

func main() {
	if len(os.Args) < 2 {
		if err := runServe(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	switch os.Args[1] {
	case "serve":
		if err := runServe(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "invite":
		if err := runInviteCLI(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "peer":
		if err := runPeerCLI(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "healthcheck":
		if err := runHealthcheck(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
	default:
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Usage: telepat-coord <command>

Commands:
  serve                                         Run the Telepat Coordinator server (default)
  invite create [--label NAME] [--ttl 24h]      Create a one-time coord_invite token
  peer add --ik <base64url> [--label NAME]      Allowlist an Ed25519 peer public key
  peer revoke <peer_id>                         Revoke a peer and disconnect active session
  peer list                                     List allowlisted peers
  peer stats [peer_id]                          Show peer quality index, speed, traffic & bar chart
  healthcheck [--url http://127.0.0.1:8080/healthz]`)
}

func newLogger(levelStr string) *slog.Logger {
	var lvl slog.Level
	switch levelStr {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}

func runServe() error {
	cfg, err := config.FromEnv()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	logger := newLogger(cfg.LogLevel)

	st, err := store.Open(cfg.StorePath())
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}

	geo, err := geoip.Open(cfg.GeoIPDBPath)
	if err != nil {
		return fmt.Errorf("open geoip: %w", err)
	}
	defer geo.Close()

	stunSrv, err := stun.Listen(cfg.STUNAddrs, logger, nil)
	if err != nil {
		return fmt.Errorf("start stun: %w", err)
	}

	tracker, err := stats.New(stats.Options{
		SnapshotPath: cfg.StatsSnapshotPath(),
	})
	if err != nil {
		return fmt.Errorf("init stats tracker: %w", err)
	}

	h := hub.New(st, geo, logger, hub.Options{
		CoordDomain:        cfg.CoordDomain,
		STUNPorts:          stunSrv.Ports(),
		TrustedProxyCIDRs:  cfg.TrustedProxyCIDRs,
		MaxConnections:     cfg.MaxConnections,
		AuthTimeout:        cfg.AuthTimeout,
		OpenRegistration:   cfg.OpenRegistration,
		DisablePublicExits: !cfg.AllowPublicExits,
		Stats:              tracker,
	})

	adminSrv, err := admin.Start(cfg.AdminSocketPath(), st, h)
	if err != nil {
		stunSrv.Close()
		return fmt.Errorf("start admin socket: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	stunSrv.Start(ctx)
	bgDone := make(chan struct{})
	go func() {
		defer close(bgDone)
		h.RunBackground(ctx)
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ws", h.ServeWS)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "ok",
			"online_peers":   h.OnlineCount(),
			"public_exits":   h.PublicExitCount(),
			"stun_listeners": len(stunSrv.Ports()),
		})
	})

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("telepat coordinator started",
			"listen", cfg.ListenAddr,
			"domain", cfg.CoordDomain,
			"stun_addrs", stunSrv.Addrs(),
			"geoip_enabled", cfg.GeoIPDBPath != "",
			"open_registration", cfg.OpenRegistration,
			"allow_public_exits", cfg.AllowPublicExits,
			"data_plane_relay", false,
		)
		var serveErr error
		if cfg.TLSCertFile != "" {
			serveErr = httpSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down coordinator")
	case srvErr := <-errCh:
		stop()
		return srvErr
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	_ = adminSrv.Close(shutCtx)
	stunSrv.Close()
	stunSrv.Wait()
	<-bgDone
	return nil
}

func adminClientFromEnv() (*admin.Client, error) {
	cfg, err := config.FromEnv()
	if err != nil {
		return nil, err
	}
	return admin.NewClient(cfg.AdminSocketPath(), cfg.StorePath()), nil
}

func runInviteCLI(args []string) error {
	if len(args) < 1 || args[0] != "create" {
		return errors.New("usage: telepat-coord invite create [--label NAME] [--ttl 24h]")
	}
	fs := flag.NewFlagSet("invite create", flag.ContinueOnError)
	label := fs.String("label", "", "human label for the invited peer")
	ttl := fs.Duration("ttl", 24*time.Hour, "invite lifetime (max 24h)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cli, err := adminClientFromEnv()
	if err != nil {
		return err
	}
	res, err := cli.CreateInvite(*label, *ttl)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	return nil
}

func runPeerCLI(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: telepat-coord peer <add|revoke|list>")
	}
	cli, err := adminClientFromEnv()
	if err != nil {
		return err
	}

	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("peer add", flag.ContinueOnError)
		ik := fs.String("ik", "", "Ed25519 public key (base64url unpadded)")
		label := fs.String("label", "", "human label")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *ik == "" {
			return errors.New("--ik is required")
		}
		rec, err := cli.AddPeer(*ik, *label)
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(rec, "", "  ")
		fmt.Println(string(out))
		return nil

	case "revoke":
		if len(args) < 2 {
			return errors.New("usage: telepat-coord peer revoke <peer_id>")
		}
		if err := cli.RevokePeer(args[1]); err != nil {
			return err
		}
		fmt.Printf("revoked %s\n", args[1])
		return nil

	case "list":
		peers, err := cli.ListPeers()
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(peers, "", "  ")
		fmt.Println(string(out))
		return nil

	case "stats":
		peerID := ""
		if len(args) >= 2 {
			peerID = args[1]
		}
		list, err := cli.PeerStats(peerID)
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(list, "", "  ")
		fmt.Println(string(out))
		return nil

	default:
		return fmt.Errorf("unknown peer subcommand %q", args[0])
	}
}

func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	url := fs.String("url", "http://127.0.0.1:8080/healthz", "healthz URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cli := &http.Client{Timeout: 3 * time.Second}
	resp, err := cli.Get(*url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}
