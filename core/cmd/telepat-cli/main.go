package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	tpcrypto "telepat/core/pkg/crypto"
	"telepat/core/pkg/node"
	"telepat/core/pkg/proxy"
	tpsignal "telepat/core/pkg/signal"
)

type persistedKey struct {
	IKPriv       string `json:"ik_priv"`
	EKPriv       string `json:"ek_priv"`
	EKValidUntil int64  `json:"ek_valid_until"`
}

func main() {
	mode := flag.String("mode", "exit", "Peer mode: exit | client | dual")
	name := flag.String("name", "Telepat-CLI", "Display name for invite URI")
	coord := flag.String("coord", "ws://127.0.0.1:18880/v1/ws", "Coordinator WS/WSS URL")
	invite := flag.String("invite", "", "Coordinator invite token")
	keyFile := flag.String("keyfile", "", "Path to JSON key file (auto-generated if missing)")
	trustURIs := flag.String("trust", "", "Comma-separated telepat://peer/v1?... URIs to trust")
	targetPeer := flag.String("target", "", "Target Exit peer_id for client/dual mode")
	socksAddr := flag.String("socks", "127.0.0.1:1080", "Local SOCKS5 listen address (client/dual)")
	rateMbps := flag.Int("rate", 15, "Exit max speed in Mbps")
	dailyMB := flag.Int64("daily-mb", 0, "Exit daily volume quota in MB (0 = unlimited)")
	publicExit := flag.Bool("public-exit", false, "Advertise exit node in the public map catalog for anyone")
	allowPublic := flag.Bool("allow-public", false, "Allow client mode to connect to public exit nodes")
	udpPort := flag.Int("udp-port", 0, "UDP listen port (0 = ephemeral)")
	allowLoopback := flag.Bool("allow-loopback", false, "Allow loopback egress (local testing ONLY)")
	flag.Parse()

	id, err := loadOrCreateIdentity(*keyFile)
	if err != nil {
		log.Fatalf("identity: %v", err)
	}

	ts := tpcrypto.NewTrustStore()
	if *trustURIs != "" {
		for _, raw := range strings.Split(*trustURIs, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			peer, err := parsePeerURI(raw)
			if err != nil {
				log.Fatalf("invalid trust URI %q: %v", raw, err)
			}
			if err := ts.Upsert(peer); err != nil {
				log.Fatalf("trust upsert: %v", err)
			}
			log.Printf("Trusted peer %s (%s)", peer.Name, peer.PeerID[:12])
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	n, err := node.New(ctx, node.Config{
		Identity:                id,
		TrustStore:              ts,
		ListenUDPPort:           *udpPort,
		AllowLoopbackForTesting: *allowLoopback,
		MaxRateMbps:             *rateMbps,
		DailyLimitMB:            *dailyMB,
		OnCoordinatorState: func(connected bool, country string, err error) {
			if connected {
				log.Printf("[coord] connected (country=%s)", country)
			} else {
				log.Printf("[coord] disconnected: %v", err)
			}
		},
		OnPeerOnline: func(p tpsignal.PeerPresence) {
			log.Printf("[peer] online %s country=%s exit=%v nat=%s load=%d%%",
				p.PeerID[:12], p.ObservedCountry, p.ExitReady, p.NATType, p.LoadPct)
		},
		OnPeerOffline: func(peerID, reason string) {
			log.Printf("[peer] offline %s (%s)", peerID[:12], reason)
		},
		OnPublicPeerOnline: func(p tpsignal.PeerPresence) {
			log.Printf("[public] online %s country=%s nat=%s load=%d%%",
				p.PeerID[:12], p.ObservedCountry, p.NATType, p.LoadPct)
		},
		OnPublicPeerOffline: func(peerID, reason string) {
			log.Printf("[public] offline %s (%s)", peerID[:12], reason)
		},
		OnTunnelState: func(state, primaryID, standbyID string, rttMS int, detail string) {
			pShort := primaryID
			if len(pShort) > 12 {
				pShort = pShort[:12]
			}
			sShort := standbyID
			if len(sShort) > 12 {
				sShort = sShort[:12]
			}
			log.Printf("[tunnel] state=%s primary=%s standby=%s rtt=%dms (%s)", state, pShort, sShort, rttMS, detail)
		},
		OnThanksReceived: func(total, delta uint64) {
			log.Printf("[thanks] received +%d (total=%d)", delta, total)
		},
		OnConnectedClients: func(clients []proxy.ConnectedClient) {
			log.Printf("[exit] connected clients: %d", len(clients))
			for _, cl := range clients {
				role := "trusted"
				if cl.IsPublic {
					role = "public"
				}
				name := cl.DisplayName
				if name == "" {
					name = cl.PeerID[:8]
				}
				log.Printf("  - %s (%s, %s, %d B)", name, role, cl.Country, cl.Bytes)
			}
		},
	})
	if err != nil {
		log.Fatalf("node init: %v", err)
	}
	defer n.Close()

	fmt.Printf("Peer ID: %s\n", id.PeerID)
	fmt.Printf("UDP Port: %d\n", n.LocalUDPPort())
	fmt.Printf("Invite URI: %s\n", tpcrypto.BuildPeerInviteURI(id, *name))

	n.SetDisplayName(*name)
	if err := n.StartCoordinator(*coord, *invite); err != nil {
		log.Fatalf("start coordinator: %v", err)
	}

	if *mode == "exit" || *mode == "dual" {
		n.SetPublicExit(*publicExit)
		n.SetExitPolicy(true, *rateMbps, *dailyMB, 3, proxy.DrainUserOff)
		log.Printf("[exit] seeding enabled (%d Mbps, dailyMB=%d, public=%v)", *rateMbps, *dailyMB, *publicExit)
	}
	if *mode == "client" || *mode == "dual" {
		addr, err := n.StartSOCKS5(*socksAddr)
		if err != nil {
			log.Fatalf("start socks5: %v", err)
		}
		log.Printf("[client] SOCKS5 listening on %s", addr)
		n.EnableClientWithScope(*targetPeer, "", *allowPublic)
	}

	<-ctx.Done()
	log.Println("shutting down cleanly (broadcasting DRAIN)...")
}

func loadOrCreateIdentity(path string) (*tpcrypto.Identity, error) {
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			var k persistedKey
			if err := json.Unmarshal(raw, &k); err != nil {
				return nil, err
			}
			ik, err := tpcrypto.DecodeB64Var(k.IKPriv)
			if err != nil {
				return nil, err
			}
			ek, err := tpcrypto.DecodeB64Exact(k.EKPriv, 32)
			if err != nil {
				return nil, err
			}
			return tpcrypto.IdentityFromRaw(ik, ek, k.EKValidUntil)
		}
	}
	id, err := tpcrypto.GenerateIdentity(0)
	if err != nil {
		return nil, err
	}
	if path != "" {
		b, _ := json.MarshalIndent(persistedKey{
			IKPriv:       tpcrypto.EncodeB64(id.IKPriv),
			EKPriv:       tpcrypto.EncodeB64(id.EKPriv),
			EKValidUntil: id.EKValidUntil,
		}, "", "  ")
		_ = os.WriteFile(path, b, 0600)
	}
	return id, nil
}

func parsePeerURI(raw string) (tpcrypto.TrustedPeer, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "telepat" {
		return tpcrypto.TrustedPeer{}, fmt.Errorf("invalid telepat URI")
	}
	q := u.Query()
	exp, _ := strconv.ParseInt(q.Get("exp"), 10, 64)
	name := q.Get("name")
	if name == "" {
		name = "Friend"
	}
	ikPub, err := tpcrypto.DecodeB64Exact(q.Get("ik"), 32)
	if err != nil {
		return tpcrypto.TrustedPeer{}, fmt.Errorf("invalid ik in URI: %w", err)
	}
	return tpcrypto.TrustedPeer{
		PeerID:             tpcrypto.PeerIDFromIK(ikPub),
		IKPub:              ikPub,
		IKPubB64:           q.Get("ik"),
		EKPubB64:           q.Get("ek"),
		EKValidUntil:       exp,
		EKSigB64:           q.Get("sig"),
		Name:               name,
		CanUseAsExit:       true,
		CanConnectAsClient: true,
		MaxStreams:         256,
	}, nil
}
