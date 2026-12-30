package geoip

import (
	"net/http"
	"net/netip"
	"testing"
)

func TestExtractClientIPAntiSpoofing(t *testing.T) {
	trusted := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("172.16.0.0/12"),
	}

	// Direct untrusted client trying to spoof X-Forwarded-For -> ignored!
	req1, _ := http.NewRequest("GET", "/v1/ws", nil)
	req1.RemoteAddr = "198.51.100.7:54321"
	req1.Header.Set("X-Forwarded-For", "1.1.1.1")
	req1.Header.Set("X-Real-IP", "8.8.8.8")
	if got := ExtractClientIP(req1, trusted); got.String() != "198.51.100.7" {
		t.Fatalf("spoofed XFF must be ignored from untrusted remote, got %s", got)
	}

	// Trusted proxy forwarding chain with spoofed leftmost IP:
	// XFF = "<spoofed>, <real_client>, <inner_proxy>" -> right-to-left picks <real_client>.
	req2, _ := http.NewRequest("GET", "/v1/ws", nil)
	req2.RemoteAddr = "127.0.0.1:41000"
	req2.Header.Set("X-Forwarded-For", "9.9.9.9, 203.0.113.42, 172.18.0.5")
	if got := ExtractClientIP(req2, trusted); got.String() != "203.0.113.42" {
		t.Fatalf("expected rightmost untrusted IP 203.0.113.42, got %s", got)
	}

	// Trusted proxy with X-Real-IP only.
	req3, _ := http.NewRequest("GET", "/v1/ws", nil)
	req3.RemoteAddr = "127.0.0.1:41001"
	req3.Header.Set("X-Real-IP", "2a01:4f8::12")
	if got := ExtractClientIP(req3, trusted); got.String() != "2a01:4f8::12" {
		t.Fatalf("expected 2a01:4f8::12, got %s", got)
	}
}

func TestResolverFallbackWithoutDB(t *testing.T) {
	r, err := Open("")
	if err != nil {
		t.Fatalf("Open empty: %v", err)
	}
	defer r.Close()
	if c := r.LookupCountry(netip.MustParseAddr("1.1.1.1")); c != UnknownCountry {
		t.Fatalf("expected ZZ without DB, got %s", c)
	}
}
