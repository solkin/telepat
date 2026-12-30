package egress

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// MaxDNSQueryBytes bounds incoming DNS wire queries to RFC 6891 safe UDP payload size,
	// preventing oversized/malformed packet floods against upstream or router resolvers.
	MaxDNSQueryBytes = 1232
	// MinDNSMessageBytes is the RFC 1035 fixed DNS header size.
	MinDNSMessageBytes = 12
)

var (
	ErrDNSQueryInvalid   = errors.New("dns query is malformed or disallowed")
	ErrDNSQueryForbidden = errors.New("dns query targets a forbidden local/private name")
)

// forbiddenDomainSuffixes blocks LAN/mDNS/corporate-intranet suffixes so remote clients
// can never enumerate devices on the sharer's Wi-Fi or corporate network.
var forbiddenDomainSuffixes = []string{
	".local",
	".lan",
	".home",
	".home.arpa",
	".localdomain",
	".localhost",
	".internal",
	".intranet",
	".corp",
	".fritz.box",
	".box",
	".localnet",
	".private",
	".invalid",
}

// IsAllowedHostname checks that host is a syntactically safe public FQDN
// (not single-label, not an internal LAN suffix, and not a private reverse-DNS pointer).
func (f Filter) IsAllowedHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || len(h) > 253 {
		return false
	}
	if f.AllowLoopbackForTesting && h == "localhost" {
		return true
	}
	// Reject bare IP literals inside FQDN checks if they are disallowed.
	if addr, err := netip.ParseAddr(h); err == nil {
		return f.IsAllowedIP(addr)
	}
	// Reject single-label hostnames (e.g. "router", "printer", "wpad", "nas").
	if !strings.Contains(h, ".") {
		return false
	}
	for _, suf := range forbiddenDomainSuffixes {
		if h == suf[1:] || strings.HasSuffix(h, suf) {
			return false
		}
	}
	if strings.HasSuffix(h, ".in-addr.arpa") || h == "in-addr.arpa" {
		addr, ok := parseIPv4ReverseARPA(h)
		if !ok {
			return false
		}
		return f.IsAllowedIP(addr)
	}
	if strings.HasSuffix(h, ".ip6.arpa") || h == "ip6.arpa" {
		addr, ok := parseIPv6ReverseARPA(h)
		if !ok {
			return false
		}
		return f.IsAllowedIP(addr)
	}
	if h == "arpa" || strings.HasSuffix(h, ".arpa") {
		return false
	}
	return true
}

// ValidateDNSQuery strictly validates a raw RFC 1035 DNS wire query before forwarding.
// Rejects oversized packets, non-queries, non-IN classes (e.g. CH version.bind),
// zone transfers / ANY amplification, and LAN/private hostnames or reverse PTRs.
func (f Filter) ValidateDNSQuery(raw []byte) error {
	if len(raw) < MinDNSMessageBytes || len(raw) > MaxDNSQueryBytes {
		return ErrDNSQueryInvalid
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return ErrDNSQueryInvalid
	}
	if hdr.Response || hdr.OpCode != 0 {
		return ErrDNSQueryInvalid
	}
	q, err := p.Question()
	if err != nil {
		return ErrDNSQueryInvalid
	}
	// Reject multi-question queries (non-standard and prone to parser confusion).
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		return ErrDNSQueryInvalid
	}
	if q.Class != dnsmessage.ClassINET {
		return ErrDNSQueryInvalid
	}
	// Reject ANY (amplification) and AXFR/IXFR (zone transfer).
	if q.Type == dnsmessage.TypeALL || q.Type == 251 || q.Type == 252 {
		return ErrDNSQueryInvalid
	}
	if !f.IsAllowedHostname(q.Name.String()) {
		return ErrDNSQueryForbidden
	}
	return nil
}

// ValidateDNSResponse inspects all A and AAAA records across Answer and Additional sections
// of a raw DNS response and returns ErrDestForbidden if any record resolves to a forbidden
// private/LAN/NAT64/local-subnet IP (blocking DNS rebinding & LAN discovery).
// Unknown RR types (e.g. HTTPS/SVCB/RRSIG) and EDNS0 OPT records are tolerated cleanly.
func (f Filter) ValidateDNSResponse(raw []byte) error {
	if len(raw) < MinDNSMessageBytes {
		return ErrDNSQueryInvalid
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return ErrDNSQueryInvalid
	}
	for _, rr := range msg.Answers {
		if err := f.checkResourceBody(rr.Body); err != nil {
			return err
		}
	}
	for _, rr := range msg.Additionals {
		if err := f.checkResourceBody(rr.Body); err != nil {
			return err
		}
	}
	return nil
}

func (f Filter) checkResourceBody(body dnsmessage.ResourceBody) error {
	switch r := body.(type) {
	case *dnsmessage.AResource:
		if !f.IsAllowedIP(netip.AddrFrom4(r.A)) {
			return ErrDestForbidden
		}
	case *dnsmessage.AAAAResource:
		if !f.IsAllowedIP(netip.AddrFrom16(r.AAAA)) {
			return ErrDestForbidden
		}
	}
	return nil
}

// BuildDNSRefusedResponse constructs a minimal RFC 1035 RCODE=REFUSED reply matching
// the query's ID and Question so clients fail immediately without timing out.
func BuildDNSRefusedResponse(query []byte) ([]byte, bool) {
	if len(query) < MinDNSMessageBytes {
		return nil, false
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, false
	}
	q, err := p.Question()
	if err != nil {
		return nil, false
	}
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			OpCode:             hdr.OpCode,
			RecursionDesired:   hdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeRefused,
		},
		Questions: []dnsmessage.Question{q},
	}
	wire, err := resp.Pack()
	if err != nil {
		return nil, false
	}
	return wire, true
}

func parseIPv4ReverseARPA(name string) (netip.Addr, bool) {
	trimmed := strings.TrimSuffix(name, ".in-addr.arpa")
	if trimmed == name {
		return netip.Addr{}, false
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) != 4 {
		// Reject partial reverse zones like "168.192.in-addr.arpa" as well.
		return netip.Addr{}, false
	}
	var b [4]byte
	for i := 0; i < 4; i++ {
		v, err := strconv.Atoi(parts[3-i])
		if err != nil || v < 0 || v > 255 {
			return netip.Addr{}, false
		}
		b[i] = byte(v)
	}
	return netip.AddrFrom4(b), true
}

func parseIPv6ReverseARPA(name string) (netip.Addr, bool) {
	trimmed := strings.TrimSuffix(name, ".ip6.arpa")
	if trimmed == name {
		return netip.Addr{}, false
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) != 32 {
		return netip.Addr{}, false
	}
	var b [16]byte
	for i := 0; i < 16; i++ {
		hiStr := parts[31-2*i]
		loStr := parts[30-2*i]
		if len(hiStr) != 1 || len(loStr) != 1 {
			return netip.Addr{}, false
		}
		hi, err1 := strconv.ParseUint(hiStr, 16, 8)
		lo, err2 := strconv.ParseUint(loStr, 16, 8)
		if err1 != nil || err2 != nil {
			return netip.Addr{}, false
		}
		b[i] = byte((hi << 4) | lo)
	}
	return netip.AddrFrom16(b), true
}
