package egress

import (
	"errors"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func buildQuery(t *testing.T, name string, qType dnsmessage.Type, qClass dnsmessage.Class) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{
				Name:  dnsmessage.MustNewName(name),
				Type:  qType,
				Class: qClass,
			},
		},
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack query %s: %v", name, err)
	}
	return raw
}

func TestValidateDNSQuery(t *testing.T) {
	bl := NewDynamicBlocklist()
	bl.SetExplicitCIDRs([]string{"2a01:4f8:1234:5678::1/64"})
	f := Filter{Blocklist: bl}

	validQueries := [][]byte{
		buildQuery(t, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET),
		buildQuery(t, "api.github.com.", dnsmessage.TypeAAAA, dnsmessage.ClassINET),
		buildQuery(t, "1.1.1.1.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.ClassINET),
		buildQuery(t, "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.ip6.arpa.", dnsmessage.TypePTR, dnsmessage.ClassINET),
	}
	for i, q := range validQueries {
		if err := f.ValidateDNSQuery(q); err != nil {
			t.Errorf("valid query %d rejected unexpectedly: %v", i, err)
		}
	}

	forbiddenNames := []string{
		"router.",
		"wpad.",
		"nas.local.",
		"printer.lan.",
		"mybox.home.arpa.",
		"intranet.corp.",
		"fritz.box.",
		"1.1.168.192.in-addr.arpa.",      // PTR for 192.168.1.1
		"168.192.in-addr.arpa.",          // Partial reverse zone
		"1.0.0.10.in-addr.arpa.",         // PTR for 10.0.0.1
		"1.0.0.127.in-addr.arpa.",        // PTR for 127.0.0.1
		// PTR for 2a01:4f8:1234:5678::1 (inside sharer's local IPv6 /64!)
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.7.6.5.4.3.2.1.8.f.4.0.1.0.a.2.ip6.arpa.",
	}
	for _, name := range forbiddenNames {
		q := buildQuery(t, name, dnsmessage.TypeA, dnsmessage.ClassINET)
		if err := f.ValidateDNSQuery(q); !errors.Is(err, ErrDNSQueryForbidden) {
			t.Errorf("expected ErrDNSQueryForbidden for %s, got %v", name, err)
		}
	}

	// Disallowed classes, types, sizes, opcodes
	invalidQueries := [][]byte{
		[]byte("short"),
		make([]byte, MaxDNSQueryBytes+1),
		buildQuery(t, "version.bind.", dnsmessage.TypeTXT, dnsmessage.ClassCHAOS),
		buildQuery(t, "example.com.", dnsmessage.TypeALL, dnsmessage.ClassINET),
		buildQuery(t, "example.com.", dnsmessage.Type(252), dnsmessage.ClassINET), // AXFR
	}
	for i, q := range invalidQueries {
		if err := f.ValidateDNSQuery(q); err == nil {
			t.Errorf("expected invalid query %d to be rejected", i)
		}
	}
}

func TestValidateDNSResponse(t *testing.T) {
	bl := NewDynamicBlocklist()
	bl.SetExplicitCIDRs([]string{"2a01:4f8:1234:5678::1/64"})
	f := Filter{Blocklist: bl}

	// Clean public response + HTTPS (unknown type 65) + OPT EDNS0 record MUST pass!
	cleanResp := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x42, Response: true},
		Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("example.com."),
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
			},
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("example.com."),
					Type:  dnsmessage.Type(65), // HTTPS RR
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.UnknownResource{Type: dnsmessage.Type(65), Data: []byte{0, 1, 0}},
			},
		},
		Additionals: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("."),
					Type:  dnsmessage.TypeOPT,
					Class: 1232,
				},
				Body: &dnsmessage.OPTResource{},
			},
		},
	}
	cleanWire, err := cleanResp.Pack()
	if err != nil {
		t.Fatalf("pack clean resp: %v", err)
	}
	if err := f.ValidateDNSResponse(cleanWire); err != nil {
		t.Fatalf("expected clean response with HTTPS+OPT to pass, got %v", err)
	}

	// DNS rebinding / LAN IP in Answer MUST be rejected!
	rebindResp := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x43, Response: true},
		Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName("rebind.attacker.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("rebind.attacker.com."),
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   1,
				},
				Body: &dnsmessage.AResource{A: [4]byte{192, 168, 1, 1}},
			},
		},
	}
	rebindWire, _ := rebindResp.Pack()
	if err := f.ValidateDNSResponse(rebindWire); !errors.Is(err, ErrDestForbidden) {
		t.Fatalf("expected ErrDestForbidden for private A answer, got %v", err)
	}

	// IPv6 inside sharer's local /64 in Additional section MUST be rejected!
	v6LanResp := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x44, Response: true},
		Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName("evil.example."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
		},
		Additionals: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("evil.example."),
					Type:  dnsmessage.TypeAAAA,
					Class: dnsmessage.ClassINET,
					TTL:   1,
				},
				Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x2a, 0x01, 0x04, 0xf8, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 1}},
			},
		},
	}
	v6Wire, _ := v6LanResp.Pack()
	if err := f.ValidateDNSResponse(v6Wire); !errors.Is(err, ErrDestForbidden) {
		t.Fatalf("expected ErrDestForbidden for local /64 AAAA record, got %v", err)
	}

	// BuildDNSRefusedResponse preserves query ID and sets RCODE=REFUSED.
	q := buildQuery(t, "nas.local.", dnsmessage.TypeA, dnsmessage.ClassINET)
	refused, ok := BuildDNSRefusedResponse(q)
	if !ok {
		t.Fatal("BuildDNSRefusedResponse failed")
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(refused); err != nil {
		t.Fatalf("unpack refused: %v", err)
	}
	if !parsed.Response || parsed.ID != 0x1234 || parsed.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("unexpected refused header: %+v", parsed.Header)
	}
}
