# Telepat Coordinator

Zero-Trust Control Plane сервер для **Telepat** ([RFC-0001](../RFC-0001-telepat.md)).

- **WSS Signaling (`/v1/ws`):** Ed25519 challenge-response, подписанные `PresenceDescriptor` (включая opt-in `public_exit`), приватные подписки `watch_peers`, публичный каталог `watch_public`, слепая маршрутизация E2E-шифрованных `signal_sealed` и offline mailbox (`store_if_offline` → `signal_queued`, TTL до 7 дней в `/data/store.json` для взаимного добавления друзей).
- **Dual-Port / Dual-IP UDP STUN (`0x1B 0x54`):** RFC 9443-совместимый `BIND_REQ`/`BIND_RESP` с rate limiting и нулевой амплификацией.
- **INV-1 (Zero Server Relay):** сервер не принимает и не пересылает ни одного байта пользовательского трафика (Data Plane).

## Быстрый запуск в Docker

```bash
cp .env.example .env
# Укажи свой домен в TELEPAT_DOMAIN
docker compose up -d --build
```

По умолчанию HTTP/WSS привязан к `127.0.0.1:8080` (для терминации TLS через Caddy/nginx), а UDP STUN (`3478/udp`, `3479/udp`) открыты напрямую.

Пример для **Caddy**:
```caddyfile
coord.example.com {
    reverse_proxy 127.0.0.1:8080
}
```
Если используешь reverse proxy, укажи его IP/подсеть в `TELEPAT_TRUSTED_PROXIES` для корректного GeoIP.

Дополнительные режимы доступа:
- `TELEPAT_OPEN_REGISTRATION=true` — разрешает подключение любых валидных Ed25519-пиров без одноразового инвайта (по умолчанию `false`, строгий allowlist; отозванные пиры отклоняются всегда).
- `TELEPAT_ALLOW_PUBLIC_EXITS=false` — отключает каталог открытых точек `watch_public` для закрытого семейного сервера (по умолчанию `true`).

## Управление доступом (Allowlist & Invites)

Команды работают поверх локального Unix-сокета (`/data/admin.sock`, `0600`) — без экспозиции админки в сеть, с мгновенным применением:

```bash
# Выдать одноразовый инвайт-токен (действует до 24ч, сгорает при первом подключении)
docker compose exec coordinator /telepat-coord invite create --label "Max" --ttl 24h

# Или добавить Ed25519 публичный ключ напрямую
docker compose exec coordinator /telepat-coord peer add --ik "<base64url_32B>" --label "Max"

# Список пиров
docker compose exec coordinator /telepat-coord peer list

# Статистика качества, скорости, трафика и 12 бакетов диаграммы по пирам
docker compose exec coordinator /telepat-coord peer stats [peer_id]

# Отозвать пира (мгновенно разрывает его активную WSS-сессию)
docker compose exec coordinator /telepat-coord peer revoke <peer_id_64_hex>
```

## Разработка и тесты

```bash
go test -race -v ./...
```
