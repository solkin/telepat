# Telepat

**Zero-Trust peer-to-peer mobile exit-node VPN over direct mTLS 1.3 QUIC — no accounts, no root, zero server traffic relay.**

Telepat lets Android phones share internet access directly with trusted friends or the community. A lightweight Go coordinator handles only presence, Dual-Port STUN NAT discovery, and end-to-end encrypted signaling; **zero bytes of user traffic ever pass through the coordinator**.

- Website & public coordinator: [telepat.app](https://telepat.app)
- Protocol specification: [RFC-0001-telepat.md](RFC-0001-telepat.md)
- Interactive architecture overview: [architecture.html](architecture.html)

## Core Invariants

1. **INV-1 — Zero Server Relay:** The coordinator serves the control plane only (WSS signaling + UDP STUN) and never relays user packets.
2. **INV-2 — Zero-Trust Coordinator:** Even a compromised coordinator cannot decrypt traffic or signaling envelopes, forge peer identities, inject unauthorized peers, or flip a private exit node into public mode.
3. **INV-3 — Zero-Trust Peer Boundary:** Exit nodes enforce post-DNS Anti-SSRF filtering (blocking RFC 1918, loopback, link-local, CGNAT, local WAN hairpinning, and port 25), per-peer rate/bandwidth quotas, and strict client-vs-exit role separation.
4. **INV-4 — Persistent TUN (Fail-Closed):** Client `tun0` stays up across exit failures and seamless failover to pre-warmed standby exits.
5. **INV-5 — Loop-Free Dual-Mode (No Root):** An Android device can act as both client and exit simultaneously using `VpnService.Builder.addDisallowedApplication` and userspace L4 proxying (`gVisor` netstack → QUIC streams/datagrams).
6. **INV-6 — No Trust Downgrade on Failover:** A VPN session to a trusted friend never fails over to a public community exit node.

## Repository Layout

| Path | Description |
|---|---|
| `core/` | Go P2P networking engine (`quic-go`, `gVisor` netstack, Dual-Port STUN, hole punching, Anti-SSRF egress, `gomobile` FFI bindings, CLI) |
| `android/` | Native Android app (Kotlin, Material 3, Android Keystore AES-256-GCM key storage, `VpnService`, Dual-Mode exit service) |
| `coordinator/` | Self-hostable Go coordinator (WSS signaling, Ed25519 auth, offline encrypted mailbox, Dual-Port UDP STUN, GeoLite2 country lookup, Unix-socket admin CLI) |
| `RFC-0001-telepat.md` | Full protocol & security specification |
| `architecture.html` | Visual architecture and protocol flow diagram |

## Download (Android)

Requires **Android 11+ (API 30)**.

- Direct latest APK: [GitHub Releases](https://github.com/solkin/telepat/releases/latest) (also mirrored via redirect at `https://telepat.app/apk`)
- Every release ships with `SHA256SUMS.txt`. Verify before installing:
  ```bash
  sha256sum -c SHA256SUMS.txt --ignore-missing
  ```
- Official release APK signing certificate SHA-256 fingerprint is documented in [SECURITY.md](SECURITY.md).

## Building from Source

### Prerequisites

- **Go** (version specified in `core/go.mod` / `coordinator/go.mod`)
- **Android SDK** (API 35) & **Android NDK** (e.g. `27.2.12479018`)
- **JDK 17** (and JDK 21 for the Gradle daemon)
- **`gomobile` & `gobind`** installed from `core/`:
  ```bash
  cd core
  go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
  gomobile init
  ```

### 1. Build the Go Core AAR & Android APK

```bash
# Build android/app/libs/telepat-core.aar (arm64 + amd64)
./core/build-android.sh

# Run unit tests and build debug APK
cd android
./gradlew testDebugUnitTest assembleDebug
```

For a signed release APK, export the signing environment variables before running `./gradlew assembleRelease`:

```bash
export ANDROID_KEYSTORE_PATH=/path/to/telepat-release.jks
export ANDROID_KEYSTORE_PASSWORD=...
export ANDROID_KEY_ALIAS=telepat
export ANDROID_KEY_PASSWORD=...
./gradlew assembleRelease
```

If these environment variables are not set (for example in forks or PR builds), Gradle falls back to producing an unsigned release APK.

### 2. Run Go Tests

```bash
(cd coordinator && go test -race ./...)
(cd core && go test -race -short ./...)
```

## Self-Hosting the Coordinator

You are never locked into `telepat.app` — you can point the Android app to your own coordinator under **Settings → Coordinator**.

```bash
cd coordinator
cp .env.example .env
# Edit TELEPAT_DOMAIN (and optional TELEPAT_OPEN_REGISTRATION / GeoIP settings)
docker compose up -d --build
```

See [coordinator/README.md](coordinator/README.md) for Caddy/nginx TLS termination, Dual-Port UDP STUN ports (`3478/udp`, `3479/udp`), invite management, and peer administration.

## Security & Threat Model

Please read [SECURITY.md](SECURITY.md) for vulnerability reporting instructions, cryptographic verification details, and explicit threat-model boundaries.

> **Disclaimer:** Telepat is experimental peer-to-peer software provided "AS IS" without warranty. It is **not** an anonymity network like Tor: direct P2P connections expose your IP address to the peer you connect to, and exit nodes observe outbound connection metadata (DNS, destination IPs, TLS SNI).

## License

Telepat is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).
