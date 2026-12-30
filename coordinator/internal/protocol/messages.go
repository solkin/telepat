package protocol

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	ProtocolVersion = 1

	// MaxWSMessageBytes enforces the RFC-0001 §3.3.A 8 KB frame cap.
	MaxWSMessageBytes = 8 * 1024

	// Presence limits per RFC-0001 §3.3.B & §9.1.
	MaxPresenceTTLSeconds   = 120
	PresenceClockSkewSecond = 15
	MaxDisplayNameRunes     = 32
	MaxDisplayNameBytes     = 96

	// Watch list and signal payload caps.
	MaxWatchPeers          = 256
	MaxPublicRosterPeers   = 64
	MaxPublicCountryFilter = 32
	MaxStatsQueryPeers     = 64
	MinSignalCiphertextLen = 16   // Poly1305 tag minimum
	MaxSignalCiphertextLen = 4096 // Fits well within 8 KB JSON envelope
	SignalMsgIDBytes       = 16
	SignalNonceBytes       = 24
	PeerIDBytes            = 32
	ChallengeBytes         = 32

	// Telemetry report limits (Zero-Trust anti-inflation / anti-replay).
	MinTelemetryPeriodSec   = 5
	MaxTelemetryPeriodSec   = 300
	MaxTelemetryAgeSec      = 300
	MaxTelemetrySkewSec     = 15
	MaxTelemetryBytesPerSec = 125_000_000 // 1 Gbps per direction plausibility ceiling
	MaxTelemetryRTTMS       = 30_000
)

// Message types on WSS /v1/ws.
const (
	TypeAuthChallenge   = "auth_challenge"
	TypeAuthResponse    = "auth_response"
	TypeAuthOK          = "auth_ok"
	TypeAuthError       = "auth_error"
	TypePresenceUpdate  = "presence_update"
	TypeWatchPeers      = "watch_peers"
	TypePeerRoster         = "peer_roster"
	TypePeerOnline         = "peer_online"
	TypePeerOffline        = "peer_offline"
	TypeWatchPublic        = "watch_public"
	TypePublicRoster       = "public_roster"
	TypePublicPeerOnline   = "public_peer_online"
	TypePublicPeerOffline  = "public_peer_offline"
	TypeSignalSealed       = "signal_sealed"
	TypeSignalQueued       = "signal_queued"
	TypeSignalError        = "signal_error"
	TypeTelemetryReport    = "telemetry_report"
	TypeTelemetryAck       = "telemetry_ack"
	TypePeerStatsReq       = "peer_stats_req"
	TypePeerStatsResp      = "peer_stats_resp"
	TypePeerThanks         = "peer_thanks"
	TypePeerThanksAck      = "peer_thanks_ack"
	TypePeerThanksReceived = "peer_thanks_received"
	TypeError              = "error"
)

// Envelope is used for initial message type dispatch.
type Envelope struct {
	Type string `json:"t"`
}

// AuthChallenge is sent by Coordinator immediately after WebSocket upgrade.
type AuthChallenge struct {
	Type   string `json:"t"`
	Nonce  string `json:"nonce"`  // 32B base64url (unpadded)
	TS     int64  `json:"ts"`     // Unix seconds
	Domain string `json:"domain"` // Coordinator domain bound into auth_sig
}

// AuthResponse is sent by Peer in response to AuthChallenge.
type AuthResponse struct {
	Type         string `json:"t"`
	IKPub        string `json:"ik_pub"`                  // 32B Ed25519 pubkey, base64url
	EKPub        string `json:"ek_pub"`                  // 32B X25519 pubkey, base64url
	EKValidUntil int64  `json:"ek_valid_until"`          // Unix seconds
	EKSig        string `json:"ek_sig"`                  // 64B Ed25519 sig, base64url
	AuthSig      string `json:"auth_sig"`                // 64B Ed25519 sig, base64url
	ProtoVer     int    `json:"proto_ver"`               // Must be 1
	CoordInvite  string `json:"coord_invite,omitempty"`  // Optional one-time invite token
}

// AuthOK is sent by Coordinator after successful authentication.
type AuthOK struct {
	Type            string `json:"t"`
	PeerID          string `json:"peer_id"`
	ObservedCountry string `json:"observed_country"`
	STUNPorts       []int  `json:"stun_ports"`
	ServerTimeMS    int64  `json:"server_time_ms"`
}

// ErrorMessage carries protocol-level error information.
type ErrorMessage struct {
	Type    string `json:"t"`
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
	MsgID   string `json:"msg_id,omitempty"`
}

// PresenceDescriptor fields are ordered alphabetically to produce exact
// RFC 8785 (JCS) canonical JSON when serialized compactly.
type PresenceDescriptor struct {
	ActiveClients int    `json:"active_clients"`
	Charging      bool   `json:"charging"`
	DisplayName   string `json:"display_name,omitempty"`
	ExitReady     bool   `json:"exit_ready"`
	ExpiresAt     int64  `json:"expires_at"`
	HasIPv6       bool   `json:"has_ipv6"`
	LoadPct       int    `json:"load_pct"`
	MaxClients    int    `json:"max_clients"`
	NATType       string `json:"nat_type"`
	NetKind       string `json:"net_kind"`
	PeerID        string `json:"peer_id"`
	PublicExit    bool   `json:"public_exit,omitempty"`
	Seq           uint64 `json:"seq"`
}

// PresenceUpdate is published by a Peer to advertise its signed state.
type PresenceUpdate struct {
	Type       string             `json:"t"`
	Descriptor PresenceDescriptor `json:"descriptor"`
	Sig        string             `json:"sig"` // 64B Ed25519 sig over telepat-presence-v1 || JCS(descriptor)
}

// PeerPresenceEntry wraps a peer's signed descriptor plus server-observed GeoIP hint.
type PeerPresenceEntry struct {
	PeerID          string             `json:"peer_id"`
	IKPub           string             `json:"ik_pub,omitempty"`
	EKPub           string             `json:"ek_pub"`
	EKValidUntil    int64              `json:"ek_valid_until"`
	EKSig           string             `json:"ek_sig"`
	ObservedCountry string             `json:"observed_country"`
	Descriptor      PresenceDescriptor `json:"descriptor"`
	Sig             string             `json:"sig"`
}

// WatchPeers sets the explicit list of PeerIDs this client subscribes to.
type WatchPeers struct {
	Type  string   `json:"t"`
	Peers []string `json:"peers"`
}

// PeerRoster is sent in response to WatchPeers with currently online watched peers.
type PeerRoster struct {
	Type  string              `json:"t"`
	Peers []PeerPresenceEntry `json:"peers"`
}

// PeerOnline notifies a watcher that a watched peer updated/published presence.
type PeerOnline struct {
	Type string            `json:"t"`
	Peer PeerPresenceEntry `json:"peer"`
}

// PeerOffline is an advisory hint that a watched peer disconnected or expired.
type PeerOffline struct {
	Type   string `json:"t"`
	PeerID string `json:"peer_id"`
	Reason string `json:"reason,omitempty"`
}

// WatchPublic subscribes/unsubscribes a client to the opt-in public exit node catalog.
type WatchPublic struct {
	Type      string   `json:"t"`
	Enabled   bool     `json:"enabled"`
	Countries []string `json:"countries,omitempty"` // Optional ISO-3166-1 alpha-2 filter; empty = all
	Limit     int      `json:"limit,omitempty"`     // 1..64 (defaults to 64)
}

// PublicRoster returns the current snapshot of online opt-in public exit nodes.
type PublicRoster struct {
	Type  string              `json:"t"`
	Peers []PeerPresenceEntry `json:"peers"`
}

// PublicPeerOnline notifies watch_public subscribers that a public exit node is available or updated.
type PublicPeerOnline struct {
	Type string            `json:"t"`
	Peer PeerPresenceEntry `json:"peer"`
}

// PublicPeerOffline notifies watch_public subscribers that a peer left the public exit catalog.
type PublicPeerOffline struct {
	Type   string `json:"t"`
	PeerID string `json:"peer_id"`
	Reason string `json:"reason,omitempty"`
}

// SignalSealed is an E2E-encrypted signaling envelope routed blindly by Coordinator.
// Optional From* fields carry the sender's self-certified public keys when initiating
// a dial_offer to a public exit node outside the sender's Trust Store.
type SignalSealed struct {
	Type             string `json:"t"`
	To               string `json:"to"`                           // 64 lowercase hex chars (32B PeerID)
	From             string `json:"from"`                         // 64 lowercase hex chars (32B PeerID)
	MsgID            string `json:"msg_id"`                       // 32 lowercase hex chars (16B)
	Nonce            string `json:"nonce"`                        // 24B base64url
	Ciphertext       string `json:"ciphertext"`                   // XChaCha20-Poly1305 ciphertext, base64url
	Sig              string `json:"sig"`                          // 64B Ed25519 sig, base64url
	FromIKPub        string `json:"from_ik_pub,omitempty"`        // Optional 32B Ed25519 pubkey, base64url
	FromEKPub        string `json:"from_ek_pub,omitempty"`        // Optional 32B X25519 pubkey, base64url
	FromEKValidUntil int64  `json:"from_ek_valid_until,omitempty"` // Optional Unix seconds
	FromEKSig        string `json:"from_ek_sig,omitempty"`        // Optional 64B Ed25519 sig, base64url
	StoreIfOffline   bool   `json:"store_if_offline,omitempty"`   // Optional: queue opaque E2E envelope if recipient offline
}

// SignalQueued acknowledges that an opaque E2E signal_sealed envelope was accepted into the offline mailbox.
type SignalQueued struct {
	Type  string `json:"t"`
	MsgID string `json:"msg_id"`
}

// TelemetryPayload contains coarse aggregate performance observations reported by
// a Client about an Exit peer. Fields are ordered alphabetically for exact RFC 8785 JCS.
// Privacy invariant: MUST NOT include target domains, IPs, ports, or per-flow timestamps.
type TelemetryPayload struct {
	BytesRX        uint64 `json:"bytes_rx"`
	BytesTX        uint64 `json:"bytes_tx"`
	DisconnectKind string `json:"disconnect_kind"` // "none" | "graceful_drain" | "hard_drop" | "punch_fail"
	LossPct        int    `json:"loss_pct"`        // 0..100
	PeriodSec      int    `json:"period_sec"`      // 5..300
	PunchOK        bool   `json:"punch_ok"`
	ReporterPeerID string `json:"reporter_peer_id"` // 64 lowercase hex chars
	RTTP50MS       int    `json:"rtt_p50_ms"`       // 0..30000
	Seq            uint64 `json:"seq"`              // Monotonic per (reporter, target)
	TargetPeerID   string `json:"target_peer_id"`   // 64 lowercase hex chars (must != reporter)
	WindowEnd      int64  `json:"window_end"`       // Unix seconds
}

// TelemetryReport is sent by a Client to report observed performance of an Exit peer.
type TelemetryReport struct {
	Type    string           `json:"t"`
	Payload TelemetryPayload `json:"payload"`
	Sig     string           `json:"sig"` // 64B Ed25519 sig over telepat-telemetry-v1 || JCS(payload)
}

// TelemetryAck acknowledges a validated telemetry report.
type TelemetryAck struct {
	Type         string `json:"t"`
	TargetPeerID string `json:"target_peer_id"`
	Seq          uint64 `json:"seq"`
}

// PeerStatsReq requests aggregated quality metrics and histogram bars for specific PeerIDs.
type PeerStatsReq struct {
	Type  string   `json:"t"`
	Peers []string `json:"peers"`
}

// StatsBar represents a single time-bucket bar for rendering a per-peer bar chart.
type StatsBar struct {
	TS         int64  `json:"ts"`          // Bucket start unix timestamp
	QualityPct int    `json:"quality_pct"` // 0..100 composite quality index for this bucket
	SpeedKbps  uint64 `json:"speed_kbps"`  // Median reported throughput in kbps
	Bytes      uint64 `json:"bytes"`       // Total bytes transferred in this bucket
	RTTMS      int    `json:"rtt_ms"`      // Median RTT in ms
	OnlinePct  int    `json:"online_pct"`  // 0..100 server-observed online ratio
	Samples    int    `json:"samples"`     // Number of validated peer reports in this bucket
}

// PeerStatsSummary is the anonymized, zero-trust quality snapshot for a single peer.
// Reporter identities are NEVER exposed.
type PeerStatsSummary struct {
	PeerID            string     `json:"peer_id"`
	QualityPct        int        `json:"quality_pct"`         // 0..100 overall quality index
	ConfidencePct     int        `json:"confidence_pct"`      // 0..100 confidence based on sample/reporter count
	OnlinePct         int        `json:"online_pct"`          // 0..100 server-observed uptime over window
	RecentSpeedKbps   uint64     `json:"recent_speed_kbps"`   // Recent throughput (latest active buckets)
	PeakSpeedKbps     uint64     `json:"peak_speed_kbps"`     // Peak bucket throughput in window
	TotalBytesWindow  uint64     `json:"total_bytes_window"`  // Total bytes across rolling window (default 1h)
	TotalBytesAll     uint64     `json:"total_bytes_all"`     // Lifetime cumulative bytes relayed through this exit
	MedianRTTMS       int        `json:"median_rtt_ms"`       // Median RTT across active window
	LossPct           int        `json:"loss_pct"`            // Median packet loss %
	PunchSuccessPct   int        `json:"punch_success_pct"`   // % of reports with direct P2P success
	HardDropsWindow   int        `json:"hard_drops_window"`   // Sudden ungraceful drops in window
	GracefulDrainsWin int        `json:"graceful_drains_win"` // Planned DRAIN handovers in window
	UniqueReporters   int                  `json:"unique_reporters"`        // Distinct peers who reported in window
	ThanksCount       uint64               `json:"thanks_count"`            // Lifetime thanks received
	RecentThanks      []ThanksEvent        `json:"recent_thanks,omitempty"` // Only populated for self-queries
	BucketSec         int                  `json:"bucket_sec"`              // Width of each bar in seconds (e.g. 300)
	Bars              []StatsBar           `json:"bars"`                    // Chronological buckets for bar chart
}

// ThanksEvent records a single appreciation gesture for the seeder's personal thanks inbox
// without exposing the sender's cryptographic PeerID.
type ThanksEvent struct {
	FromName    string `json:"from_name,omitempty"`
	FromCountry string `json:"from_country,omitempty"`
	TS          int64  `json:"ts"`
}

// PeerStatsResp returns aggregated stats for the requested peers.
type PeerStatsResp struct {
	Type  string             `json:"t"`
	Stats []PeerStatsSummary `json:"stats"`
}

// ThanksPayload is a signed Zero-Trust appreciation signal from a Client to an Exit seeder.
// Fields are ordered alphabetically for RFC 8785 JCS.
type ThanksPayload struct {
	FromPeerID   string `json:"from_peer_id"`
	Seq          uint64 `json:"seq"`
	TargetPeerID string `json:"target_peer_id"`
	TS           int64  `json:"ts"`
}

// PeerThanks is sent by a Client to thank an Exit seeder.
type PeerThanks struct {
	Type    string        `json:"t"`
	Payload ThanksPayload `json:"payload"`
	Sig     string        `json:"sig"` // 64B Ed25519 sig over telepat-thanks-v1 || JCS(payload)
}

// PeerThanksAck confirms a validated thanks gesture to the sender.
type PeerThanksAck struct {
	Type         string `json:"t"`
	TargetPeerID string `json:"target_peer_id"`
	Seq          uint64 `json:"seq"`
}

// PeerThanksReceived notifies an online seeder that someone thanked them
// (carrying optional display name and country, never raw sender PeerID).
type PeerThanksReceived struct {
	Type        string `json:"t"`
	TotalThanks uint64 `json:"total_thanks"`
	Delta       uint64 `json:"delta"`
	FromName    string `json:"from_name,omitempty"`
	FromCountry string `json:"from_country,omitempty"`
	TS          int64  `json:"ts,omitempty"`
}

var validDisconnectKinds = map[string]struct{}{
	"none":           {},
	"graceful_drain": {},
	"hard_drop":      {},
	"punch_fail":     {},
}

var validNATTypes = map[string]struct{}{
	"ipv6_direct": {},
	"open":        {},
	"eim_cone":    {},
	"edm_seq":     {},
	"edm_rand":    {},
	"unknown":     {},
}

var validNetKinds = map[string]struct{}{
	"wifi":     {},
	"cellular": {},
	"ethernet": {},
	"unknown":  {},
}

// ValidatePeerID checks that id is 64 lowercase hex chars (32 bytes).
func ValidatePeerID(id string) ([]byte, error) {
	if len(id) != PeerIDBytes*2 || id != strings.ToLower(id) {
		return nil, errors.New("invalid peer_id format")
	}
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != PeerIDBytes {
		return nil, errors.New("invalid peer_id hex")
	}
	return b, nil
}

// ValidateHexBytes checks fixed-length lowercase hex encoding.
func ValidateHexBytes(s string, expectedBytes int) ([]byte, error) {
	if len(s) != expectedBytes*2 || s != strings.ToLower(s) {
		return nil, fmt.Errorf("expected %d lowercase hex bytes", expectedBytes)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != expectedBytes {
		return nil, errors.New("invalid hex string")
	}
	return b, nil
}

// Validate checks semantic constraints of PresenceDescriptor (excluding signature).
func (d PresenceDescriptor) Validate(expectedPeerID string, nowSec int64) error {
	if d.PeerID != expectedPeerID {
		return errors.New("descriptor peer_id mismatch")
	}
	if d.Seq == 0 {
		return errors.New("seq must be >= 1")
	}
	if d.ExpiresAt <= nowSec {
		return errors.New("descriptor already expired")
	}
	if d.ExpiresAt > nowSec+MaxPresenceTTLSeconds+PresenceClockSkewSecond {
		return errors.New("descriptor ttl exceeds maximum")
	}
	if d.LoadPct < 0 || d.LoadPct > 100 {
		return errors.New("load_pct out of range [0,100]")
	}
	if d.MaxClients < 0 || d.MaxClients > 1024 {
		return errors.New("max_clients out of range")
	}
	if d.ActiveClients < 0 || d.ActiveClients > 1024 {
		return errors.New("active_clients out of range")
	}
	if _, ok := validNATTypes[d.NATType]; !ok {
		return errors.New("invalid nat_type")
	}
	if _, ok := validNetKinds[d.NetKind]; !ok {
		return errors.New("invalid net_kind")
	}
	if d.DisplayName != "" {
		if err := ValidateDisplayName(d.DisplayName); err != nil {
			return err
		}
	}
	return nil
}

// ValidateDisplayName enforces bounded length and JCS/display safety for optional peer names.
func ValidateDisplayName(name string) error {
	if len(name) > MaxDisplayNameBytes || utf8.RuneCountInString(name) > MaxDisplayNameRunes {
		return errors.New("display_name exceeds maximum length")
	}
	if strings.TrimSpace(name) != name {
		return errors.New("display_name must not have leading or trailing whitespace")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7F || r == '<' || r == '>' || r == '&' {
			return errors.New("display_name contains forbidden characters")
		}
	}
	return nil
}

// CanonicalJSON serializes PresenceDescriptor in RFC 8785 JCS canonical form.
// Because struct fields are ordered alphabetically by JSON key and contain only
// ASCII strings, booleans, and integers with no HTML characters, encoding/json
// output is byte-identical to RFC 8785 JCS.
func (d PresenceDescriptor) CanonicalJSON() ([]byte, error) {
	return json.Marshal(d)
}

// Validate checks Zero-Trust semantic and plausibility constraints on TelemetryPayload.
func (p TelemetryPayload) Validate(expectedReporterID string, nowSec int64) error {
	if p.ReporterPeerID != expectedReporterID {
		return errors.New("reporter_peer_id mismatch")
	}
	if _, err := ValidatePeerID(p.TargetPeerID); err != nil {
		return errors.New("invalid target_peer_id")
	}
	if p.TargetPeerID == p.ReporterPeerID {
		return errors.New("self-reporting is forbidden")
	}
	if p.Seq == 0 {
		return errors.New("seq must be >= 1")
	}
	if p.PeriodSec < MinTelemetryPeriodSec || p.PeriodSec > MaxTelemetryPeriodSec {
		return errors.New("period_sec out of range [5,300]")
	}
	if p.WindowEnd < nowSec-MaxTelemetryAgeSec || p.WindowEnd > nowSec+MaxTelemetrySkewSec {
		return errors.New("window_end outside acceptable window")
	}
	maxBytes := uint64(p.PeriodSec) * MaxTelemetryBytesPerSec
	if p.BytesRX > maxBytes || p.BytesTX > maxBytes {
		return errors.New("reported byte count exceeds plausibility cap")
	}
	if p.RTTP50MS < 0 || p.RTTP50MS > MaxTelemetryRTTMS {
		return errors.New("rtt_p50_ms out of range [0,30000]")
	}
	if p.LossPct < 0 || p.LossPct > 100 {
		return errors.New("loss_pct out of range [0,100]")
	}
	if _, ok := validDisconnectKinds[p.DisconnectKind]; !ok {
		return errors.New("invalid disconnect_kind")
	}
	if !p.PunchOK && (p.BytesRX > 0 || p.BytesTX > 0) {
		return errors.New("cannot report traffic bytes when punch_ok is false")
	}
	return nil
}

// CanonicalJSON serializes TelemetryPayload in RFC 8785 JCS canonical form.
func (p TelemetryPayload) CanonicalJSON() ([]byte, error) {
	return json.Marshal(p)
}

// Validate checks Zero-Trust constraints on ThanksPayload (no self-thanking, bounded timestamp).
func (p ThanksPayload) Validate(expectedFromID string, nowSec int64) error {
	if p.FromPeerID != expectedFromID {
		return errors.New("from_peer_id mismatch")
	}
	if _, err := ValidatePeerID(p.TargetPeerID); err != nil {
		return errors.New("invalid target_peer_id")
	}
	if p.TargetPeerID == p.FromPeerID {
		return errors.New("self-thanking is forbidden")
	}
	if p.Seq == 0 {
		return errors.New("seq must be >= 1")
	}
	if p.TS < nowSec-60 || p.TS > nowSec+MaxTelemetrySkewSec {
		return errors.New("ts outside acceptable window")
	}
	return nil
}

// CanonicalJSON serializes ThanksPayload in RFC 8785 JCS canonical form.
func (p ThanksPayload) CanonicalJSON() ([]byte, error) {
	return json.Marshal(p)
}
