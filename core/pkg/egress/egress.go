package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrDestForbidden = errors.New("destination address or port is forbidden by anti-ssrf policy")
	ErrQuotaExceeded = errors.New("seeder daily volume quota exceeded")
)

// Static IANA special-purpose, transitional, and NAT64 prefixes that MUST NEVER
// be reachable from a Telepat Exit node.
var blockedIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "This host"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),  // RFC 7526 Deprecated 6to4 Relay Anycast
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 Benchmarking / Fake-IP VPNs
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved & Broadcast
}

var blockedIPv6Prefixes = []netip.Prefix{
	netip.MustParsePrefix("::/96"),           // Deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 SIIT IPv4-translated
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 Well-Known Prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 Local-Use
	netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2001:2::/48"),     // RFC 5180 Benchmarking
	netip.MustParsePrefix("2001:10::/28"),    // RFC 4843 Deprecated ORCHID
	netip.MustParsePrefix("2001:20::/28"),    // RFC 7343 ORCHIDv2
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 Documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4 (embeds arbitrary IPv4)
	netip.MustParsePrefix("fec0::/10"),       // RFC 3879 Deprecated Site-Local
}

// blockedPorts rejects port 0, SMTP spam (25), SMB/NetBIOS/RPC, and classic
// LAN-discovery / UDP reflection-amplification ports to protect the sharer's LAN and IP reputation.
var blockedPorts = map[uint16]struct{}{
	0:     {}, // Invalid
	19:    {}, // Chargen (UDP amplification)
	25:    {}, // SMTP (spam / IP blacklisting)
	67:    {}, // DHCP server
	68:    {}, // DHCP client
	111:   {}, // ONC RPC / Portmapper (amplification)
	135:   {}, // MS-RPC
	137:   {}, // NetBIOS Name Service
	138:   {}, // NetBIOS Datagram
	139:   {}, // NetBIOS Session
	161:   {}, // SNMP (amplification / router management)
	162:   {}, // SNMP Trap
	389:   {}, // LDAP / CLDAP (amplification)
	445:   {}, // SMB / CIFS
	1900:  {}, // SSDP / UPnP (LAN & amplification)
	5353:  {}, // mDNS (LAN discovery)
	5355:  {}, // LLMNR (LAN discovery)
	11211: {}, // Memcached (UDP amplification)
}

// DynamicBlocklist tracks live host/LAN prefixes (e.g. IPv6 GUA /64 LAN subnets,
// corporate public subnets) and the node's own external STUN IPs (anti-hairpinning).
// Safe for concurrent reads and updates; nil receiver is a no-op.
type DynamicBlocklist struct {
	mu              sync.RWMutex
	osPrefixes      []netip.Prefix
	explicitPrefix  []netip.Prefix
	selfExternalIPs []netip.Addr
}

func NewDynamicBlocklist() *DynamicBlocklist {
	return &DynamicBlocklist{}
}

// SetExplicitPrefixes replaces platform-supplied interface prefixes (e.g. Android LinkProperties).
func (b *DynamicBlocklist) SetExplicitPrefixes(prefixes []netip.Prefix) {
	if b == nil {
		return
	}
	clean := sanitizePrefixes(prefixes)
	b.mu.Lock()
	b.explicitPrefix = clean
	b.mu.Unlock()
}

// SetExplicitCIDRs parses comma/slice CIDR strings (e.g. "2a01:db8:1:2::5/64") into local prefixes.
func (b *DynamicBlocklist) SetExplicitCIDRs(cidrs []string) {
	if b == nil {
		return
	}
	parsed := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if p, err := netip.ParsePrefix(raw); err == nil {
			parsed = append(parsed, p)
		} else if a, err := netip.ParseAddr(raw); err == nil {
			a = a.Unmap()
			parsed = append(parsed, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	b.SetExplicitPrefixes(parsed)
}

// SetSelfExternalIPs records the node's own observed public IPs (from STUN) to prevent
// NAT hairpinning / loopback attacks against port-forwarded LAN services or router WAN UI.
func (b *DynamicBlocklist) SetSelfExternalIPs(addrs []netip.Addr) {
	if b == nil {
		return
	}
	clean := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		if a.Zone() != "" {
			a = a.WithZone("")
		}
		clean = append(clean, a)
	}
	b.mu.Lock()
	b.selfExternalIPs = clean
	b.mu.Unlock()
}

// RefreshFromOS reads local OS interface prefixes via net.InterfaceAddrs (best-effort;
// on Android 11+ SELinux may restrict netlink, so SetExplicitPrefixes supplements this).
func (b *DynamicBlocklist) RefreshFromOS() {
	if b == nil {
		return
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	var prefixes []netip.Prefix
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		ones, bits := ipNet.Mask.Size()
		if bits == 0 {
			continue
		}
		if addr.Is4() && bits == 128 && ones >= 96 {
			ones -= 96
		}
		p := netip.PrefixFrom(addr, ones)
		prefixes = append(prefixes, p)
	}
	clean := sanitizePrefixes(prefixes)
	b.mu.Lock()
	b.osPrefixes = clean
	b.mu.Unlock()
}

// ContainsLocalSubnet reports whether addr falls inside any blocked local interface subnet
// (excluding selfExternalIPs, so two peers behind the same mobile carrier CGNAT IP can still hole-punch).
func (b *DynamicBlocklist) ContainsLocalSubnet(addr netip.Addr) bool {
	if b == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, p := range b.explicitPrefix {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range b.osPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Contains reports whether addr falls inside any blocked local interface subnet or matches
// one of the sharer's own external IPs.
func (b *DynamicBlocklist) Contains(addr netip.Addr) bool {
	if b == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ip := range b.selfExternalIPs {
		if ip == addr {
			return true
		}
	}
	for _, p := range b.explicitPrefix {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range b.osPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func sanitizePrefixes(in []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	seen := make(map[netip.Prefix]struct{}, len(in))
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		addr := p.Addr().Unmap()
		if addr.Zone() != "" {
			addr = addr.WithZone("")
		}
		bits := p.Bits()
		// Guard against bogus default routes (/0) or overly broad masks that would blackhole the internet.
		if addr.Is4() {
			if p.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			if bits < 8 || bits > 32 {
				continue
			}
		} else {
			if bits < 48 || bits > 128 {
				continue
			}
		}
		masked := netip.PrefixFrom(addr, bits).Masked()
		if _, dup := seen[masked]; dup {
			continue
		}
		seen[masked] = struct{}{}
		out = append(out, masked)
	}
	return out
}

// Filter implements RFC-0001 §3.4 mandatory post-DNS Anti-SSRF / LAN protection.
type Filter struct {
	// AllowLoopbackForTesting MUST remain false in production.
	// Only enabled in isolated local loopback integration tests.
	AllowLoopbackForTesting bool

	// Blocklist optionally holds live local interface subnets (IPv4 + IPv6 /64)
	// and the sharer's own external STUN IPs to prevent LAN/hairpin pivots.
	Blocklist *DynamicBlocklist

	// PublicDNSServers optionally overrides the public DNS resolvers used by SafeDialTCP
	// and ExitServer DNS proxy. Defaults to 1.1.1.1:53 and 8.8.8.8:53.
	PublicDNSServers []string
}

var defaultPublicDNS = []string{"1.1.1.1:53", "8.8.8.8:53"}

func (f Filter) publicDNSList() []string {
	if len(f.PublicDNSServers) > 0 {
		return f.PublicDNSServers
	}
	return defaultPublicDNS
}

// IsAllowedIP returns true only for publicly routable unicast IPv4/IPv6 addresses
// outside the sharer's local subnets and own external IPs.
func (f Filter) IsAllowedIP(addr netip.Addr) bool {
	if !f.isAllowedPublicUnicast(addr) {
		return false
	}
	if f.Blocklist != nil && f.Blocklist.Contains(addr) {
		return false
	}
	return true
}

// IsAllowedPunchIP checks whether addr is a safe public target for untrusted UDP hole punching:
// blocks all private/LAN/loopback/NAT64/local-subnet IPs while still allowing peers that share
// the same mobile carrier CGNAT external IPv4 to punch on distinct UDP ports.
func (f Filter) IsAllowedPunchIP(addr netip.Addr) bool {
	if !f.isAllowedPublicUnicast(addr) {
		return false
	}
	if f.Blocklist != nil && f.Blocklist.ContainsLocalSubnet(addr) {
		return false
	}
	return true
}

func (f Filter) isAllowedPublicUnicast(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.Zone() != "" {
		return false // Reject scoped IPv6 zone IDs (e.g. %wlan0)
	}
	addr = addr.Unmap() // Normalize IPv4-mapped IPv6 (::ffff:0:0/96) before checking!

	if f.AllowLoopbackForTesting && addr.IsLoopback() {
		return true
	}

	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}

	if addr.Is4() {
		for _, p := range blockedIPv4Prefixes {
			if p.Contains(addr) {
				return false
			}
		}
	} else {
		for _, p := range blockedIPv6Prefixes {
			if p.Contains(addr) {
				return false
			}
		}
	}
	return true
}

// IsAllowedPort rejects port 0, SMTP port 25, SMB/NetBIOS, and amplification/LAN ports.
func (f Filter) IsAllowedPort(port uint16) bool {
	_, blocked := blockedPorts[port]
	return !blocked
}

// ResolveAllowedIPs resolves host (IP literal or public FQDN) using public DNS
// (avoiding the sharer's LAN router resolver) and returns only Anti-SSRF-approved IPs.
func (f Filter) ResolveAllowedIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if !f.IsAllowedIP(addr) {
			return nil, ErrDestForbidden
		}
		return []netip.Addr{addr.Unmap()}, nil
	}

	if !f.IsAllowedHostname(host) {
		return nil, ErrDestForbidden
	}

	ips, err := f.lookupHost(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("dns lookup failed: %w", err)
	}

	var allowed []netip.Addr
	for _, ip := range ips {
		if f.IsAllowedIP(ip) {
			allowed = append(allowed, ip.Unmap())
		}
	}
	if len(allowed) == 0 {
		return nil, ErrDestForbidden
	}
	return allowed, nil
}

func (f Filter) lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if f.AllowLoopbackForTesting {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	// Resolve via public anycast DNS so remote clients cannot probe or enumerate
	// hostnames on the sharer's home/corporate LAN router resolver.
	var lastErr error
	for _, srv := range f.publicDNSList() {
		rctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(dctx, "udp", srv)
			},
		}
		ips, err := r.LookupNetIP(rctx, "ip", host)
		cancel()
		if err == nil {
			return ips, nil
		}
		lastErr = err
		// If DNS itself answered NXDOMAIN (no such host), do not retry another server.
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, err
		}
	}
	return nil, lastErr
}

// SafeDialTCP resolves host (if FQDN), validates EVERY resolved IP AFTER DNS resolution
// (preventing DNS rebinding attacks), and dials up to 4 validated IPs within an 8s total budget.
func (f Filter) SafeDialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if !f.IsAllowedPort(port) {
		return nil, ErrDestForbidden
	}

	totalCtx, cancelTotal := context.WithTimeout(ctx, 8*time.Second)
	defer cancelTotal()

	allowed, err := f.ResolveAllowedIPs(totalCtx, host)
	if err != nil {
		return nil, err
	}

	const maxAttempts = 4
	if len(allowed) > maxAttempts {
		allowed = allowed[:maxAttempts]
	}

	var lastErr error
	for i, ip := range allowed {
		perAttempt := 4 * time.Second
		if i == len(allowed)-1 {
			perAttempt = 8 * time.Second // Let final attempt use full remaining budget
		}
		dialer := net.Dialer{Timeout: perAttempt}
		conn, err := dialer.DialContext(totalCtx, "tcp", netip.AddrPortFrom(ip, port).String())
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if totalCtx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// Limiter enforces Seeder speed cap (default 15 Mbps so phone stays cool) and
// optional daily volume quota (0 = unlimited default).
type Limiter struct {
	mu              sync.Mutex
	bytesPerSec     float64
	burstBytes      float64
	tokens          float64
	lastRefill      time.Time
	dailyLimitBytes int64
	usedTodayBytes  atomic.Int64
	dayStartUnix    int64
	nowFn           func() time.Time
}

func NewLimiter(speedMbps int, dailyLimitMB int64) *Limiter {
	l := &Limiter{
		nowFn:        time.Now,
		dayStartUnix: time.Now().Truncate(24 * time.Hour).Unix(),
	}
	l.Update(speedMbps, dailyLimitMB)
	return l
}

func (l *Limiter) Update(speedMbps int, dailyLimitMB int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if speedMbps <= 0 {
		l.bytesPerSec = 0
		l.burstBytes = 0
	} else {
		l.bytesPerSec = float64(speedMbps) * 1_000_000.0 / 8.0
		l.burstBytes = l.bytesPerSec * 0.25
		if l.burstBytes < 32768 {
			l.burstBytes = 32768
		}
		l.tokens = l.burstBytes
	}
	l.lastRefill = l.nowFn()
	if dailyLimitMB <= 0 {
		l.dailyLimitBytes = 0
	} else {
		l.dailyLimitBytes = dailyLimitMB * 1_048_576
	}
}

// SetUsedTodayBytes seeds the daily quota counter (e.g. from persisted Android daily history)
// so restarting the app does not bypass the sharer's daily volume limit.
func (l *Limiter) SetUsedTodayBytes(bytes int64) {
	if bytes < 0 {
		bytes = 0
	}
	now := l.nowFn()
	today := now.Truncate(24 * time.Hour).Unix()
	l.mu.Lock()
	if today != l.dayStartUnix {
		l.dayStartUnix = today
		l.usedTodayBytes.Store(bytes)
	} else if cur := l.usedTodayBytes.Load(); bytes > cur {
		l.usedTodayBytes.Store(bytes)
	}
	l.mu.Unlock()
}

// Wait enforces quota and rate-limits n bytes, respecting ctx cancellation.
func (l *Limiter) Wait(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}

	// Daily quota check (0 = unlimited).
	now := l.nowFn()
	today := now.Truncate(24 * time.Hour).Unix()

	l.mu.Lock()
	if today != l.dayStartUnix {
		l.dayStartUnix = today
		l.usedTodayBytes.Store(0)
	}
	limit := l.dailyLimitBytes
	rate := l.bytesPerSec
	if limit > 0 && l.usedTodayBytes.Load()+int64(n) > limit {
		l.mu.Unlock()
		return ErrQuotaExceeded
	}
	l.usedTodayBytes.Add(int64(n))

	if rate <= 0 {
		l.mu.Unlock()
		return nil
	}

	elapsed := now.Sub(l.lastRefill).Seconds()
	if elapsed > 0 {
		l.tokens += elapsed * rate
		if l.tokens > l.burstBytes {
			l.tokens = l.burstBytes
		}
		l.lastRefill = now
	}
	l.tokens -= float64(n)
	var waitDur time.Duration
	if l.tokens < 0 {
		waitDur = time.Duration((-l.tokens / rate) * float64(time.Second))
	}
	l.mu.Unlock()

	if waitDur <= 0 {
		return nil
	}
	t := time.NewTimer(waitDur)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *Limiter) UsedTodayBytes() int64 {
	return l.usedTodayBytes.Load()
}
