package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds all Coordinator runtime settings.
type Config struct {
	ListenAddr        string         // HTTP/WSS listen address (e.g. ":8080")
	CoordDomain       string         // Domain bound into Ed25519 auth_sig (e.g. "telepat.app")
	STUNAddrs         []string       // Dual-Port or Dual-IP UDP STUN addresses (e.g. ":3478", ":3479")
	DataDir           string         // Directory for store.json and admin.sock
	GeoIPDBPath       string         // Optional MaxMind GeoLite2-Country.mmdb path
	TrustedProxyCIDRs []netip.Prefix // Only trust X-Forwarded-For / X-Real-IP from these CIDRs
	TLSCertFile       string         // Optional direct TLS cert (leave empty when behind Caddy/nginx)
	TLSKeyFile        string         // Optional direct TLS key
	MaxConnections    int            // Max concurrent WSS connections
	AuthTimeout       time.Duration  // Max time to complete Ed25519 handshake
	OpenRegistration  bool           // Allow any valid Ed25519 peer without a coord_invite token
	AllowPublicExits  bool           // Allow peers with signed public_exit=true to appear in watch_public catalog
	LogLevel          string         // debug | info | warn | error
}

// FromEnv loads and validates Coordinator configuration from environment variables.
func FromEnv() (Config, error) {
	maxConns, err := envIntOr("TELEPAT_MAX_CONNS", 4096)
	if err != nil {
		return Config{}, err
	}
	authTimeout, err := envDurationOr("TELEPAT_AUTH_TIMEOUT", 10*time.Second)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		ListenAddr:     envOr("TELEPAT_LISTEN_ADDR", ":8080"),
		CoordDomain:    strings.TrimSpace(envOr("TELEPAT_DOMAIN", "localhost")),
		STUNAddrs:      splitCSV(envOr("TELEPAT_STUN_ADDRS", ":3478,:3479")),
		DataDir:        envOr("TELEPAT_DATA_DIR", "/data"),
		GeoIPDBPath:    strings.TrimSpace(os.Getenv("TELEPAT_GEOIP_DB")),
		TLSCertFile:    strings.TrimSpace(os.Getenv("TELEPAT_TLS_CERT")),
		TLSKeyFile:     strings.TrimSpace(os.Getenv("TELEPAT_TLS_KEY")),
		MaxConnections:   maxConns,
		AuthTimeout:      authTimeout,
		OpenRegistration: envBoolOr("TELEPAT_OPEN_REGISTRATION", false),
		AllowPublicExits: envBoolOr("TELEPAT_ALLOW_PUBLIC_EXITS", true),
		LogLevel:         strings.ToLower(envOr("TELEPAT_LOG_LEVEL", "info")),
	}

	if rawCIDRs := strings.TrimSpace(os.Getenv("TELEPAT_TRUSTED_PROXIES")); rawCIDRs != "" {
		for _, item := range splitCSV(rawCIDRs) {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				// Allow bare IP as /32 or /128
				addr, addrErr := netip.ParseAddr(item)
				if addrErr != nil {
					return Config{}, fmt.Errorf("invalid TELEPAT_TRUSTED_PROXIES entry %q: %w", item, err)
				}
				p = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
			}
			cfg.TrustedProxyCIDRs = append(cfg.TrustedProxyCIDRs, p)
		}
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks invariants required for safe operation.
func (c Config) Validate() error {
	if c.ListenAddr == "" {
		return errors.New("TELEPAT_LISTEN_ADDR must not be empty")
	}
	if c.CoordDomain == "" {
		return errors.New("TELEPAT_DOMAIN must not be empty")
	}
	if len(c.STUNAddrs) < 2 {
		return errors.New("TELEPAT_STUN_ADDRS must specify at least 2 UDP endpoints for Dual-Port/Dual-IP NAT classification (RFC-0001 §4.2)")
	}
	for _, a := range c.STUNAddrs {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return fmt.Errorf("invalid STUN addr %q: %w", a, err)
		}
	}
	if c.DataDir == "" {
		return errors.New("TELEPAT_DATA_DIR must not be empty")
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return errors.New("TELEPAT_TLS_CERT and TELEPAT_TLS_KEY must both be set or both empty")
	}
	if c.MaxConnections < 1 {
		return errors.New("TELEPAT_MAX_CONNS must be >= 1")
	}
	if c.AuthTimeout <= 0 {
		return errors.New("TELEPAT_AUTH_TIMEOUT must be > 0")
	}
	return nil
}

func (c Config) StorePath() string {
	return filepath.Join(c.DataDir, "store.json")
}

func (c Config) AdminSocketPath() string {
	return filepath.Join(c.DataDir, "admin.sock")
}

func (c Config) StatsSnapshotPath() string {
	return filepath.Join(c.DataDir, "stats.json")
}

func envOr(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

func envBoolOr(k string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func envIntOr(k string, def int) (int, error) {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid integer for %s=%q: %w", k, v, err)
	}
	return n, nil
}

func envDurationOr(k string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid duration for %s=%q: %w", k, v, err)
	}
	return d, nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
