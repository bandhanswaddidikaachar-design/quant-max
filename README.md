# QuantMax (`quantrinitylab/quant-max`)

Standalone UGC gaming platform for Quantrinity, replacing the archived read-only `Minecraft-` stub with a 100% license-clean permissive stack (`Godot` MIT + `Nakama` Apache-2.0 / `Colyseus` MIT).

> **Repo Boundary (ADR-031):** `quant-max` is a standalone repository strictly outside `quant-platform`. It consumes spine contracts (`@quant/id-sdk`, `@quant/pay-sdk`, `@quant/trust-sdk`, `@quant/events`) over HTTP/JSON, OIDC, and NATS only, and imports **zero** code, assets, textures, or shaders from the archived `Minecraft-` stub.

---

## Architecture

- **Engine:** `godotengine/godot` (**MIT**, `PINNED-LIB`, zero GPL modules).
- **Multiplayer Sidecar:** `heroiclabs/nakama` (**Apache-2.0**, primary sidecar pinned in `infra/game-compose.yml` alongside PostgreSQL 17.2) with `colyseus/colyseus` (**MIT**) as Stage-1 benchmark candidate.
- **Control & Hub Service (`services/game-hub`):** Zero-dependency Node.js 24 ESM service backed by `node:sqlite` in WAL mode (`PRAGMA journal_mode = WAL`, `synchronous = FULL`, `foreign_keys = ON`) mirroring the isolated PostgreSQL schema in `db/001_max_schema.sql` (`quant_max`).

### Core Subsystems (`services/game-hub`)

1. **Sandboxed UGC Game Manifest & Moderation Registry**
   - Verifies creator **Ed25519** signatures over canonical game manifests and SHA-256 package digests.
   - Enforces age ratings (`E`, `E10+`, `T`, `M`), deterministic resource budgets (`maxMemoryMb <= 512`, `maxFrameCpuMs <= 16`, `maxDrawCalls <= 2000`, `maxBundleMb <= 128`), and strict capability allowlisting.
   - Fail-closed sandbox rejects raw filesystem access (`fs.*`), unrestricted/raw network sockets (`net.*`), shell/process/native/eval escapes, non-HTTPS or private/loopback egress targets, and any `Minecraft-` stub references.
   - **Instant Takedown Kill-Switch:** Atomically marks a game `TAKEN_DOWN`, terminates active matches, revokes active QuantChat party invites, disables marketplace listings, and appends an immutable moderation audit record.

2. **Multiplayer Matchmaking, QuantChat Party Invites & Anti-Tamper Leaderboards**
   - Match lifecycle (`OPEN` -> `IN_PROGRESS` -> `COMPLETED`) across `nakama` / `colyseus` backends.
   - Signed **QuantChat** party invite deep-links (`quantchat://max/join/<match_id>?invite=...&nonce=...&sig=...`) with TTL expiry, usage caps, HMAC-SHA256 verification, and revocation.
   - **Anti-Tamper Leaderboards:** Validates HMAC-SHA256 match attestations, participant membership, single-use nonce replay protection, integer score bounds, minimum match duration, and integer score-velocity limits; every accepted and rejected submission is recorded in an append-only audit table.

3. **Creator Marketplace & Idempotent QuantPay Entitlements**
   - Strictly integer minor-unit (`price_paise`, INR) creator marketplace listings.
   - Signed **QuantPay** purchase receipts verified with timing-safe HMAC-SHA256 and processed idempotently by `receipt_id` (replays return the existing grant without duplicates; payload mutations on a reused `receipt_id` fail closed with `409 Conflict`; unsigned/forged receipts grant nothing).

---

## Quick Start

### Run Tests (Zero Dependencies, Node 24+)

```bash
node --test services/game-hub/tests/game-hub.test.mjs
```

### Start `game-hub` Locally

```bash
node services/game-hub/src/index.mjs
# Listening on http://127.0.0.1:4330
```

### Start Pinned Nakama + PostgreSQL Sidecars

```bash
docker compose -f infra/game-compose.yml up -d
```

---

## Key Endpoints (`services/game-hub`)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | Liveness + SQLite WAL journal mode check |
| `GET` | `/mcp` | MCP capability descriptor |
| `POST` | `/v1/ugc/games` | Publish Ed25519-signed, sandbox-validated UGC game manifest |
| `GET` | `/v1/ugc/games` | List UGC games (filterable by `status`, `ageRating`) |
| `GET` | `/v1/ugc/games/:gameId` | Fetch UGC game manifest & status |
| `POST` | `/v1/ugc/games/:gameId/takedown` | Instant moderation takedown kill-switch |
| `POST` | `/v1/matches` | Create multiplayer match |
| `POST` | `/v1/matches/:matchId/join` | Join an open match |
| `POST` | `/v1/matches/:matchId/start` | Transition match to `IN_PROGRESS` |
| `POST` | `/v1/matches/:matchId/complete` | Transition match to `COMPLETED` |
| `POST` | `/v1/matches/:matchId/invites` | Issue signed `quantchat://max/join/<match_id>` party invite |
| `POST` | `/v1/invites/accept` | Verify & redeem signed QuantChat party invite deep-link |
| `POST` | `/v1/invites/:inviteId/revoke` | Revoke an active party invite |
| `POST` | `/v1/leaderboards/:gameId/scores` | Submit attested score with anti-tamper bounds enforcement |
| `GET` | `/v1/leaderboards/:gameId` | Fetch ranked accepted leaderboard |
| `POST` | `/v1/marketplace/items` | Create creator marketplace SKU (integer `pricePaise`) |
| `POST` | `/v1/marketplace/receipts` | Process signed QuantPay purchase receipt idempotently |
| `GET` | `/v1/marketplace/entitlements` | List granted player entitlements |

---

## License

MIT — see [`LICENSE`](./LICENSE) and [`NOTICES.txt`](./NOTICES.txt).
