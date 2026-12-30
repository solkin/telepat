# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately via **GitHub Security Advisories**:
- https://github.com/solkin/telepat/security/advisories/new

Include as much detail as possible:
- Affected component (`core`, `android`, `coordinator`, or protocol in `RFC-0001-telepat.md`)
- Steps to reproduce or proof-of-concept
- Potential impact and which invariant (`INV-1`–`INV-6`) or security boundary is violated

You can expect an initial acknowledgment within **72 hours** and coordinated disclosure once a fix is ready.

## Supported Versions

Security fixes are applied to the latest release on `main`.

## Threat Model & Scope

### In Scope

- Cryptographic flaws in identity (`Ed25519`), signaling key exchange (`X25519` + `XChaCha20-Poly1305`), P2P transport (`mTLS 1.3 QUIC`), or punch probe authentication (`HMAC-SHA256`)
- Violations of `RFC-0001` invariants (`INV-1` Zero Server Relay, `INV-2` Zero-Trust Coordinator, `INV-3` Peer Boundary, `INV-4` Persistent TUN / kill-switch leaks, `INV-5` Dual-Mode loop isolation, `INV-6` No Trust Downgrade on Failover)
- Anti-SSRF bypasses allowing a remote peer to reach an exit node's local network (RFC 1918, loopback, link-local, CGNAT, local WAN IP, DNS rebinding, or blocked ports)
- Local secret exposure on Android (Keystore encryption, cleartext `ws://` downgrade, backup leaks)
- Coordinator authentication bypasses, invite replay, privilege escalation, or memory/amplification DoS

### Explicitly Out of Scope (by Design)

Per [RFC-0001 §1.2](RFC-0001-telepat.md):
- **Global passive observer / traffic correlation:** Telepat is a direct P2P VPN, not a mixnet or Tor-style anonymity network.
- **Peer IP visibility:** Direct UDP/QUIC hole punching inherently reveals your IP address to the peer you connect to.
- **Exit node metadata visibility:** Like any VPN endpoint or Wi-Fi hotspot, an exit node and its ISP can observe DNS lookups, destination IPs, and TLS SNI hostnames (while end-to-end TLS payloads remain encrypted). Use your Trusted Circle for sensitive browsing.
- **Modified third-party exit nodes:** While the official Android client enforces zero traffic logging and Anti-SSRF filtering, open-source software cannot remotely attest that an untrusted third-party peer runs unmodified code.

## Verifying Official Android Releases

Official APK releases published on [GitHub Releases](https://github.com/solkin/telepat/releases) are signed with a dedicated RSA-4096 release key.

Verify the APK signature with `apksigner`:

```bash
apksigner verify --print-certs telepat.apk
```

Expected signing certificate SHA-256 digest:

```text
18:7E:74:7E:A0:EF:96:14:CB:11:F5:88:09:9A:40:BB:26:41:08:FF:73:6F:04:58:BB:15:DD:61:64:EA:12:DD
```
