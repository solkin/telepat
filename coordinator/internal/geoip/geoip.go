package geoip

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

const UnknownCountry = "ZZ"

// Resolver maps IP addresses to ISO-3166-1 alpha-2 country codes.
type Resolver struct {
	db *maxminddb.Reader
}

type mmdbCountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// Open initializes a GeoIP resolver from an optional MaxMind Country MMDB file.
// If dbPath is empty, the resolver operates in fallback mode and returns "ZZ".
func Open(dbPath string) (*Resolver, error) {
	if dbPath == "" {
		return &Resolver{}, nil
	}
	db, err := maxminddb.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("open geoip db %q: %w", dbPath, err)
	}
	return &Resolver{db: db}, nil
}

// Close releases underlying MMDB resources.
func (r *Resolver) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}

// LookupCountry returns an uppercase 2-letter ISO country code or "ZZ" if unknown.
func (r *Resolver) LookupCountry(addr netip.Addr) string {
	if r == nil || r.db == nil || !addr.IsValid() {
		return UnknownCountry
	}
	addr = addr.Unmap()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() {
		return UnknownCountry
	}
	var rec mmdbCountryRecord
	if err := r.db.Lookup(net.IP(addr.AsSlice()), &rec); err != nil {
		return UnknownCountry
	}
	code := strings.ToUpper(strings.TrimSpace(rec.Country.ISOCode))
	if len(code) != 2 {
		return UnknownCountry
	}
	return code
}

// ExtractClientIP determines the real client IP of an HTTP request.
// Proxy headers (X-Forwarded-For, X-Real-IP) are ONLY trusted when the direct
// peer TCP address belongs to trustedProxies (Zero-Trust anti-spoofing).
func ExtractClientIP(r *http.Request, trustedProxies []netip.Prefix) netip.Addr {
	direct := parseHostIP(r.RemoteAddr)
	if !direct.IsValid() || len(trustedProxies) == 0 || !isTrusted(direct, trustedProxies) {
		return direct
	}

	// Walk X-Forwarded-For from right to left, skipping trusted proxy hops,
	// and take the first untrusted client IP.
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
			if err != nil {
				break
			}
			cand = cand.Unmap()
			if !isTrusted(cand, trustedProxies) {
				return cand
			}
		}
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if cand, err := netip.ParseAddr(xri); err == nil {
			return cand.Unmap()
		}
	}

	return direct
}

func parseHostIP(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func isTrusted(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
