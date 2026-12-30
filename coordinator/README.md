# Telepat Coordinator

Zero-Trust Control Plane server for **Telepat** ([RFC-0001](../RFC-0001-telepat.md)).

- **WSS Signaling (`/v1/ws`):** Ed25519 challenge-response, signed `PresenceDescriptor` (including opt-in `public_exit`), private `watch_peers` subscriptions, public `watch_public` catalog, blind routing of E2E-encrypted `signal_sealed` envelopes, and an offline encrypted mailbox (`store_if_offline` → `signal_queued`, TTL up to 7 days in `/data/store.json` for mutual friend pairing).
- **Dual-Port / Dual-IP UDP STUN (`0x1B 0x54`):** RFC 9443-compatible `BIND_REQ`/`BIND_RESP` with rate limiting and zero amplification.
- **INV-1 (Zero Server Relay):** Never accepts or forwards a single byte of user Data Plane traffic.

## Quick Start with Docker

```bash
cp .env.example .env
# Edit .env and set TELEPAT_DOMAIN to your public domain
docker compose up -d --build
```

By default, HTTP/WSS binds to `127.0.0.1:8080` (for TLS termination via Caddy/nginx, since release Android builds require `wss://`), while Dual-Port UDP STUN (`3478/udp`, `3479/udp`) is exposed directly.

Example **Caddy** config:
```caddyfile
coord.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

When running behind a reverse proxy, set `TELEPAT_TRUSTED_PROXIES` to your proxy IP/CIDR so GeoIP lookups see the client's real IP.

Optional access modes:
- `TELEPAT_OPEN_REGISTRATION=true` — admits any valid Ed25519 peer without a one-time invite token (default: `false`, strict allowlist; revoked peers are always rejected).
- `TELEPAT_ALLOW_PUBLIC_EXITS=false` — disables the `watch_public` catalog for a private family/friends coordinator (default: `true`).

## Access Management (Allowlist & Invites)

Admin commands talk over a local Unix socket (`/data/admin.sock`, `0600`) with zero network exposure and immediate effect:

```bash
# Issue a one-time invite token (valid up to 24h, burned on first auth)
docker compose exec coordinator /telepat-coord invite create --label "Max" --ttl 24h

# Or allowlist an Ed25519 public key directly
docker compose exec coordinator /telepat-coord peer add --ik "<base64url_32B>" --label "Max"

# List registered peers
docker compose exec coordinator /telepat-coord peer list

# Inspect peer quality, throughput, traffic, and 12-bucket chart
docker compose exec coordinator /telepat-coord peer stats [peer_id]

# Revoke a peer (immediately disconnects active WSS session)
docker compose exec coordinator /telepat-coord peer revoke <peer_id_64_hex>
```

## Development & Tests

```bash
go test -race -v ./...
```
