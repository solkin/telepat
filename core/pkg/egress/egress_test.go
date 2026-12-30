package egress

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestAntiSSRFFilter(t *testing.T) {
	bl := NewDynamicBlocklist()
	bl.SetExplicitCIDRs([]string{
		"2a01:4f8:1234:5678::42/64", // Sharer's home IPv6 GUA LAN /64
		"198.41.128.10/24",          // Hypothetical corporate public IPv4 subnet
		"0.0.0.0/0",                 // Bogus default route MUST be ignored
		"::/0",                      // Bogus IPv6 default route MUST be ignored
	})
	bl.SetSelfExternalIPs([]netip.Addr{
		netip.MustParseAddr("91.200.10.55"), // Sharer's own WAN IP (anti-hairpinning)
	})

	f := Filter{Blocklist: bl}

	blocked := []string{
		"127.0.0.1",
		"127.1.2.3",
		"::1",
		"10.0.0.1",
		"172.16.5.10",
		"192.168.1.1",
		"100.64.0.1",
		"100.127.255.254",
		"169.254.169.254",
		"0.0.0.0",
		"0.1.2.3",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"192.0.0.1",
		"192.0.2.1",       // TEST-NET-1
		"198.51.100.5",    // TEST-NET-2
		"203.0.113.9",     // TEST-NET-3
		"198.18.0.1",      // Benchmarking / Fake-IP
		"198.19.255.254",  // Benchmarking / Fake-IP
		"192.88.99.1",     // 6to4 relay
		"::ffff:127.0.0.1",
		"::ffff:192.168.0.1",
		"::ffff:100.64.1.1",
		"::127.0.0.1",               // Deprecated IPv4-compatible IPv6
		"::192.168.1.1",             // Deprecated IPv4-compatible IPv6
		"::ffff:0:192.168.1.1",      // SIIT IPv4-translated
		"64:ff9b::192.168.1.1",      // NAT64 well-known prefix
		"64:ff9b::127.0.0.1",        // NAT64 well-known prefix -> loopback
		"64:ff9b:1::10.0.0.1",       // NAT64 local-use prefix
		"100::1",                    // Discard-only
		"2001::1",                   // Teredo
		"2001:2::1",                 // IPv6 Benchmarking
		"2001:db8::1",               // IPv6 Documentation
		"2002:c0a8:0101::1",         // 6to4 embedding 192.168.1.1
		"fe80::1",
		"fe80::1%wlan0",             // Scoped IPv6 zone
		"2606:4700:4700::1111%eth0", // Public IPv6 with zone ID
		"fec0::1",                   // Deprecated site-local
		"fc00::1",
		"fd12:3456::1",
		"ff02::1",
		// Dynamic blocklist: sharer's IPv6 LAN /64, corporate subnet, own WAN IP
		"2a01:4f8:1234:5678::1",
		"2a01:4f8:1234:5678:dead:beef::9",
		"198.41.128.1",
		"91.200.10.55",
		"::ffff:91.200.10.55",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if f.IsAllowedIP(ip) {
			t.Errorf("expected Anti-SSRF to BLOCK %s", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"91.200.10.56", // Neighbor outside own /32 external IP
		"2606:4700:4700::1111",
		"2a01:4f8:1234:5679::1", // Different /64 outside local LAN
		"::ffff:1.1.1.1",
	}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if !f.IsAllowedIP(ip) {
			t.Errorf("expected Anti-SSRF to ALLOW %s", s)
		}
	}

	// Own external IP is blocked for egress (anti-hairpinning) but allowed for CGNAT P2P punch.
	if f.IsAllowedIP(netip.MustParseAddr("91.200.10.55")) {
		t.Error("expected own external IP to be blocked for egress")
	}
	if !f.IsAllowedPunchIP(netip.MustParseAddr("91.200.10.55")) {
		t.Error("expected shared carrier CGNAT external IP to remain allowed for UDP hole punching")
	}
	if f.IsAllowedPunchIP(netip.MustParseAddr("2a01:4f8:1234:5678::1")) {
		t.Error("expected local IPv6 /64 LAN subnet to remain blocked for UDP hole punching")
	}

	for _, p := range []uint16{0, 19, 25, 67, 68, 111, 135, 137, 138, 139, 161, 162, 389, 445, 1900, 5353, 5355, 11211} {
		if f.IsAllowedPort(p) {
			t.Errorf("expected port %d to be blocked", p)
		}
	}
	for _, p := range []uint16{22, 53, 80, 443, 465, 587, 853, 8080, 8443} {
		if !f.IsAllowedPort(p) {
			t.Errorf("expected port %d to be allowed", p)
		}
	}

	// SafeDialTCP must immediately reject loopback, LAN hostnames, & blocked ports without dialing.
	if _, err := f.SafeDialTCP(context.Background(), "127.0.0.1", 80); !errors.Is(err, ErrDestForbidden) {
		t.Fatalf("expected ErrDestForbidden for 127.0.0.1, got %v", err)
	}
	if _, err := f.SafeDialTCP(context.Background(), "1.1.1.1", 25); !errors.Is(err, ErrDestForbidden) {
		t.Fatalf("expected ErrDestForbidden for port 25, got %v", err)
	}
	if _, err := f.SafeDialTCP(context.Background(), "1.1.1.1", 445); !errors.Is(err, ErrDestForbidden) {
		t.Fatalf("expected ErrDestForbidden for port 445, got %v", err)
	}
	if _, err := f.SafeDialTCP(context.Background(), "nas.local", 80); !errors.Is(err, ErrDestForbidden) {
		t.Fatalf("expected ErrDestForbidden for nas.local, got %v", err)
	}
	if _, err := f.SafeDialTCP(context.Background(), "router", 80); !errors.Is(err, ErrDestForbidden) {
		t.Fatalf("expected ErrDestForbidden for single-label hostname, got %v", err)
	}
}

func TestLimiterQuotaAndThrottle(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	l := NewLimiter(100, 1) // 1 MB daily quota
	l.nowFn = func() time.Time { return now }

	ctx := context.Background()
	if err := l.Wait(ctx, 512*1024); err != nil {
		t.Fatalf("first half MB should pass: %v", err)
	}
	if err := l.Wait(ctx, 600*1024); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded over 1 MB, got %v", err)
	}

	// Advancing to next UTC day resets daily quota cleanly.
	now = now.Add(24 * time.Hour)
	if err := l.Wait(ctx, 512*1024); err != nil {
		t.Fatalf("expected quota reset on new day, got %v", err)
	}

	// Seeding already-used bytes (e.g. after app restart) enforces remaining quota immediately.
	l2 := NewLimiter(100, 1)
	l2.nowFn = func() time.Time { return now }
	l2.SetUsedTodayBytes(900 * 1024)
	if err := l2.Wait(ctx, 200*1024); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded after SetUsedTodayBytes, got %v", err)
	}
}
