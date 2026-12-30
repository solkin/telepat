package config

import "testing"

func TestConfigValidation(t *testing.T) {
	t.Setenv("TELEPAT_DOMAIN", "telepat.app")
	t.Setenv("TELEPAT_STUN_ADDRS", ":3478,:3479")
	t.Setenv("TELEPAT_TRUSTED_PROXIES", "127.0.0.1,172.16.0.0/12")
	t.Setenv("TELEPAT_DATA_DIR", "/tmp/telepat-test")

	cfg, err := FromEnv()
	if err != nil {
		t.Fatalf("valid config failed: %v", err)
	}
	if len(cfg.TrustedProxyCIDRs) != 2 {
		t.Fatalf("expected 2 trusted proxy CIDRs, got %d", len(cfg.TrustedProxyCIDRs))
	}

	// Less than 2 STUN addresses violates RFC-0001 §4.2 Dual-Port requirement.
	t.Setenv("TELEPAT_STUN_ADDRS", ":3478")
	if _, err := FromEnv(); err == nil {
		t.Fatalf("expected error with < 2 STUN addresses")
	}

	// Mismatched TLS cert/key.
	t.Setenv("TELEPAT_STUN_ADDRS", ":3478,:3479")
	t.Setenv("TELEPAT_TLS_CERT", "/cert.pem")
	t.Setenv("TELEPAT_TLS_KEY", "")
	if _, err := FromEnv(); err == nil {
		t.Fatalf("expected error for cert without key")
	}

	// Invalid integer/duration env must error instead of silently falling back.
	t.Setenv("TELEPAT_TLS_CERT", "")
	t.Setenv("TELEPAT_MAX_CONNS", "not-a-number")
	if _, err := FromEnv(); err == nil {
		t.Fatalf("expected parse error for invalid TELEPAT_MAX_CONNS")
	}
	t.Setenv("TELEPAT_MAX_CONNS", "100")
	t.Setenv("TELEPAT_AUTH_TIMEOUT", "bad-dur")
	if _, err := FromEnv(); err == nil {
		t.Fatalf("expected parse error for invalid TELEPAT_AUTH_TIMEOUT")
	}
}
