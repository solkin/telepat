package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func mustKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func TestBase64StrictCanonical(t *testing.T) {
	raw := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	enc := EncodeB64(raw)

	got, err := DecodeB64Exact(enc, len(raw))
	if err != nil {
		t.Fatalf("expected valid decode, got %v", err)
	}
	if string(got) != string(raw) {
		t.Fatalf("roundtrip mismatch")
	}

	// Reject padded base64url.
	padded := base64.URLEncoding.EncodeToString(raw)
	if _, err := DecodeB64Exact(padded, len(raw)); err == nil {
		t.Fatalf("expected error for padded base64url %q", padded)
	}

	// Reject wrong length.
	if _, err := DecodeB64Exact(enc, len(raw)+1); err == nil {
		t.Fatalf("expected length mismatch error")
	}

	// Reject non-canonical trailing bits: last char of 1-byte raw [0x00] is "AA"; "AB" also decodes to [0x00] in lenient decoders.
	if _, err := DecodeB64Exact("AB", 1); err == nil {
		t.Fatalf("expected non-canonical trailing bit rejection")
	}
}

func TestDomainSeparationAndSignatures(t *testing.T) {
	pub, priv := mustKeypair(t)
	peerID := PeerIDFromIK(pub)
	if _, err := ValidatePeerID(peerID); err != nil {
		t.Fatalf("PeerIDFromIK invalid: %v", err)
	}
	if _, err := ValidatePeerID(strings.ToUpper(peerID)); err == nil {
		t.Fatalf("uppercase peer_id must be rejected")
	}

	// Auth signature bound to domain and ts.
	challenge := make([]byte, ChallengeBytes)
	_, _ = rand.Read(challenge)
	ts := int64(1766960000)
	authSig := ed25519.Sign(priv, AuthSigningPayload(challenge, ts, "telepat.app"))

	if !VerifyAuthSig(pub, challenge, ts, "telepat.app", authSig) {
		t.Fatalf("valid auth sig failed")
	}
	if VerifyAuthSig(pub, challenge, ts, "evil.telepat.app", authSig) {
		t.Fatalf("auth sig must not verify for different domain")
	}
	if VerifyAuthSig(pub, challenge, ts+1, "telepat.app", authSig) {
		t.Fatalf("auth sig must not verify for different ts")
	}

	// EK signature.
	ekPub := make([]byte, X25519KeySize)
	_, _ = rand.Read(ekPub)
	ekSig := ed25519.Sign(priv, EKSigningPayload(ekPub, ts+3600))
	if !VerifyEKSig(pub, ekPub, ts+3600, ekSig) {
		t.Fatalf("valid ek sig failed")
	}
	if VerifyEKSig(pub, ekPub, ts+3601, ekSig) {
		t.Fatalf("ek sig must not verify with modified valid_until")
	}

	// Presence signature & JCS key order.
	desc := PresenceDescriptor{
		ActiveClients: 1,
		Charging:      true,
		ExitReady:     true,
		ExpiresAt:     ts + 120,
		HasIPv6:       true,
		LoadPct:       25,
		MaxClients:    3,
		NATType:       "eim_cone",
		NetKind:       "wifi",
		PeerID:        peerID,
		Seq:           7,
	}
	jcs, err := desc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	expectedPrefix := `{"active_clients":1,"charging":true,"exit_ready":true,"expires_at":`
	if !strings.HasPrefix(string(jcs), expectedPrefix) {
		t.Fatalf("unexpected JCS key ordering: %s", string(jcs))
	}

	presPayload, _ := PresenceSigningPayload(desc)
	presSig := ed25519.Sign(priv, presPayload)
	if !VerifyPresenceSig(pub, desc, presSig) {
		t.Fatalf("valid presence sig failed")
	}
	descTampered := desc
	descTampered.LoadPct = 99
	if VerifyPresenceSig(pub, descTampered, presSig) {
		t.Fatalf("tampered presence sig must fail")
	}

	// Signal signature.
	toBytes := make([]byte, PeerIDBytes)
	fromBytes, _ := hex.DecodeString(peerID)
	msgID := make([]byte, SignalMsgIDBytes)
	nonce := make([]byte, SignalNonceBytes)
	ct := make([]byte, 32)
	_, _ = rand.Read(toBytes)
	_, _ = rand.Read(msgID)
	_, _ = rand.Read(nonce)
	_, _ = rand.Read(ct)

	sigSig := ed25519.Sign(priv, SignalSigningPayload(toBytes, fromBytes, msgID, nonce, ct))
	if !VerifySignalSig(pub, toBytes, fromBytes, msgID, nonce, ct, sigSig) {
		t.Fatalf("valid signal sig failed")
	}
	ct[0] ^= 0xFF
	if VerifySignalSig(pub, toBytes, fromBytes, msgID, nonce, ct, sigSig) {
		t.Fatalf("tampered ciphertext must fail signal verification")
	}
}

func TestPresenceValidationEdgeCases(t *testing.T) {
	pub, _ := mustKeypair(t)
	pid := PeerIDFromIK(pub)
	now := int64(1766960000)

	base := func() PresenceDescriptor {
		return PresenceDescriptor{
			ActiveClients: 0,
			Charging:      false,
			ExitReady:     true,
			ExpiresAt:     now + 120,
			HasIPv6:       false,
			LoadPct:       10,
			MaxClients:    3,
			NATType:       "eim_cone",
			NetKind:       "wifi",
			PeerID:        pid,
			Seq:           1,
		}
	}

	if err := base().Validate(pid, now); err != nil {
		t.Fatalf("valid descriptor failed: %v", err)
	}

	cases := []struct {
		name string
		mod  func(*PresenceDescriptor)
	}{
		{"wrong_peer", func(d *PresenceDescriptor) { d.PeerID = strings.Repeat("0", 64) }},
		{"zero_seq", func(d *PresenceDescriptor) { d.Seq = 0 }},
		{"expired", func(d *PresenceDescriptor) { d.ExpiresAt = now }},
		{"ttl_too_long", func(d *PresenceDescriptor) { d.ExpiresAt = now + MaxPresenceTTLSeconds + PresenceClockSkewSecond + 1 }},
		{"neg_load", func(d *PresenceDescriptor) { d.LoadPct = -1 }},
		{"over_load", func(d *PresenceDescriptor) { d.LoadPct = 101 }},
		{"bad_nat", func(d *PresenceDescriptor) { d.NATType = "symmetric_magic" }},
		{"bad_net", func(d *PresenceDescriptor) { d.NetKind = "satellite" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := base()
			tc.mod(&d)
			if err := d.Validate(pid, now); err == nil {
				t.Fatalf("expected error for case %s", tc.name)
			}
		})
	}
}

func TestTelemetrySigningAndValidationEdgeCases(t *testing.T) {
	pubA, privA := mustKeypair(t)
	pubB, _ := mustKeypair(t)
	idA := PeerIDFromIK(pubA)
	idB := PeerIDFromIK(pubB)
	now := int64(1766960000)

	base := func() TelemetryPayload {
		return TelemetryPayload{
			BytesRX:        10_000_000,
			BytesTX:        2_000_000,
			DisconnectKind: "none",
			LossPct:        1,
			PeriodSec:      30,
			PunchOK:        true,
			ReporterPeerID: idA,
			RTTP50MS:       42,
			Seq:            1,
			TargetPeerID:   idB,
			WindowEnd:      now,
		}
	}

	p := base()
	if err := p.Validate(idA, now); err != nil {
		t.Fatalf("valid telemetry failed: %v", err)
	}
	jcs, err := p.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if !strings.HasPrefix(string(jcs), `{"bytes_rx":10000000,"bytes_tx":2000000,"disconnect_kind":"none"`) {
		t.Fatalf("unexpected telemetry JCS ordering: %s", string(jcs))
	}

	signBytes, _ := TelemetrySigningPayload(p)
	sig := ed25519.Sign(privA, signBytes)
	if !VerifyTelemetrySig(pubA, p, sig) {
		t.Fatalf("valid telemetry sig failed")
	}
	pTampered := p
	pTampered.BytesRX = 999
	if VerifyTelemetrySig(pubA, pTampered, sig) {
		t.Fatalf("tampered telemetry must fail signature check")
	}

	cases := []struct {
		name string
		mod  func(*TelemetryPayload)
	}{
		{"self_report", func(x *TelemetryPayload) { x.TargetPeerID = idA }},
		{"spoof_reporter", func(x *TelemetryPayload) { x.ReporterPeerID = idB }},
		{"bad_target", func(x *TelemetryPayload) { x.TargetPeerID = "not-hex" }},
		{"zero_seq", func(x *TelemetryPayload) { x.Seq = 0 }},
		{"period_too_short", func(x *TelemetryPayload) { x.PeriodSec = 4 }},
		{"period_too_long", func(x *TelemetryPayload) { x.PeriodSec = 301 }},
		{"window_too_old", func(x *TelemetryPayload) { x.WindowEnd = now - MaxTelemetryAgeSec - 1 }},
		{"window_future", func(x *TelemetryPayload) { x.WindowEnd = now + MaxTelemetrySkewSec + 1 }},
		{"bytes_inflated", func(x *TelemetryPayload) { x.BytesRX = uint64(x.PeriodSec)*MaxTelemetryBytesPerSec + 1 }},
		{"bytes_without_punch", func(x *TelemetryPayload) { x.PunchOK = false; x.BytesRX = 100 }},
		{"bad_rtt", func(x *TelemetryPayload) { x.RTTP50MS = MaxTelemetryRTTMS + 1 }},
		{"bad_loss", func(x *TelemetryPayload) { x.LossPct = 101 }},
		{"bad_disconnect", func(x *TelemetryPayload) { x.DisconnectKind = "exploded" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := base()
			tc.mod(&x)
			if err := x.Validate(idA, now); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestPresenceDescriptorPublicExitJCSBackwardCompat(t *testing.T) {
	pub, priv := mustKeypair(t)
	pid := PeerIDFromIK(pub)
	ts := int64(1766960000)

	// When PublicExit is false, field MUST be omitted for v1 backward compatibility.
	dPriv := PresenceDescriptor{
		ActiveClients: 0,
		Charging:      true,
		ExitReady:     true,
		ExpiresAt:     ts + 120,
		HasIPv6:       false,
		LoadPct:       5,
		MaxClients:    3,
		NATType:       "eim_cone",
		NetKind:       "wifi",
		PeerID:        pid,
		PublicExit:    false,
		Seq:           1,
	}
	jcsPriv, err := dPriv.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON private: %v", err)
	}
	if strings.Contains(string(jcsPriv), "public_exit") {
		t.Fatalf("public_exit=false must be omitted in JCS: %s", string(jcsPriv))
	}

	// When PublicExit is true, it MUST appear alphabetically between peer_id and seq.
	dPub := dPriv
	dPub.PublicExit = true
	jcsPub, err := dPub.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON public: %v", err)
	}
	wantSub := `"peer_id":"` + pid + `","public_exit":true,"seq":1}`
	if !strings.HasSuffix(string(jcsPub), wantSub) {
		t.Fatalf("unexpected public_exit JCS order: %s", string(jcsPub))
	}

	payload, _ := PresenceSigningPayload(dPub)
	sig := ed25519.Sign(priv, payload)
	if !VerifyPresenceSig(pub, dPub, sig) {
		t.Fatalf("valid public_exit presence signature failed")
	}
	// Flipping PublicExit after signing MUST invalidate signature (Zero-Trust INV-2).
	if VerifyPresenceSig(pub, dPriv, sig) {
		t.Fatalf("flipping public_exit must invalidate signature")
	}

	// DisplayName JCS ordering (between charging and exit_ready) and validation edge cases.
	dNamed := dPub
	dNamed.DisplayName = "Игорь Pixel"
	if err := dNamed.Validate(pid, ts); err != nil {
		t.Fatalf("valid UTF-8 display_name failed: %v", err)
	}
	jcsNamed, err := dNamed.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON named: %v", err)
	}
	if !strings.Contains(string(jcsNamed), `"charging":true,"display_name":"Игорь Pixel","exit_ready":true`) {
		t.Fatalf("unexpected display_name JCS order: %s", string(jcsNamed))
	}
	for _, bad := range []string{" lead", "trail ", "bad<tag>", "a&b", "line\nbreak", strings.Repeat("я", 33)} {
		dBad := dPub
		dBad.DisplayName = bad
		if err := dBad.Validate(pid, ts); err == nil {
			t.Fatalf("expected invalid display_name %q to fail validation", bad)
		}
	}
}
