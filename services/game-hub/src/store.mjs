/**
 * SQLite WAL store (node:sqlite) for QuantMax Game Hub.
 *
 * Enforces:
 *   - PRAGMA journal_mode = WAL, synchronous = FULL, foreign_keys = ON
 *   - Integer-only scores, durations, and INR paise money columns
 *   - Append-only immutability triggers on ugc_moderation_events and leaderboard_scores
 *   - Mirrors db/001_max_schema.sql (quant_max schema)
 */

import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS ugc_games (
  id                      TEXT PRIMARY KEY,
  slug                    TEXT NOT NULL UNIQUE,
  title                   TEXT NOT NULL,
  creator_id              TEXT NOT NULL,
  engine                  TEXT NOT NULL CHECK (engine IN ('godot-4')),
  version                 TEXT NOT NULL,
  package_sha256          TEXT NOT NULL CHECK (length(package_sha256) = 64),
  creator_public_key_pem  TEXT NOT NULL,
  manifest_signature_b64  TEXT NOT NULL,
  age_rating              TEXT NOT NULL CHECK (age_rating IN ('E', 'E10+', 'T', 'M')),
  permissions_json        TEXT NOT NULL DEFAULT '[]',
  https_allowlist_json    TEXT NOT NULL DEFAULT '[]',
  resource_budget_json    TEXT NOT NULL DEFAULT '{}',
  max_score_per_match     INTEGER NOT NULL CHECK (typeof(max_score_per_match) = 'integer' AND max_score_per_match > 0),
  min_match_duration_ms   INTEGER NOT NULL CHECK (typeof(min_match_duration_ms) = 'integer' AND min_match_duration_ms >= 1000),
  max_score_rate_per_sec  INTEGER NOT NULL CHECK (typeof(max_score_rate_per_sec) = 'integer' AND max_score_rate_per_sec > 0),
  status                  TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'TAKEN_DOWN')),
  takedown_reason         TEXT NOT NULL DEFAULT '',
  takedown_by             TEXT NOT NULL DEFAULT '',
  takedown_at             TEXT,
  created_at              TEXT NOT NULL,
  updated_at              TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ugc_games_status
  ON ugc_games (status, age_rating, created_at DESC);

CREATE TABLE IF NOT EXISTS ugc_moderation_events (
  seq          INTEGER PRIMARY KEY AUTOINCREMENT,
  id           TEXT NOT NULL UNIQUE,
  game_id      TEXT NOT NULL REFERENCES ugc_games(id),
  action       TEXT NOT NULL CHECK (action IN ('PUBLISH', 'SUSPEND', 'TAKEDOWN', 'SANDBOX_REJECT')),
  actor_id     TEXT NOT NULL,
  reason       TEXT NOT NULL DEFAULT '',
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ugc_mod_events_game
  ON ugc_moderation_events (game_id, seq);

CREATE TABLE IF NOT EXISTS matches (
  id              TEXT PRIMARY KEY,
  game_id         TEXT NOT NULL REFERENCES ugc_games(id),
  host_player_id  TEXT NOT NULL,
  backend         TEXT NOT NULL CHECK (backend IN ('nakama', 'colyseus')),
  region          TEXT NOT NULL,
  mode            TEXT NOT NULL,
  max_players     INTEGER NOT NULL CHECK (typeof(max_players) = 'integer' AND max_players >= 2 AND max_players <= 64),
  status          TEXT NOT NULL CHECK (status IN ('OPEN', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED', 'TERMINATED_BY_TAKEDOWN')),
  started_at_ms   INTEGER,
  ended_at_ms     INTEGER,
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_matches_game_status
  ON matches (game_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS match_players (
  match_id   TEXT NOT NULL REFERENCES matches(id),
  player_id  TEXT NOT NULL,
  role       TEXT NOT NULL CHECK (role IN ('HOST', 'MEMBER')),
  joined_at  TEXT NOT NULL,
  PRIMARY KEY (match_id, player_id)
);

CREATE TABLE IF NOT EXISTS party_invites (
  id          TEXT PRIMARY KEY,
  match_id    TEXT NOT NULL REFERENCES matches(id),
  game_id     TEXT NOT NULL REFERENCES ugc_games(id),
  inviter_id  TEXT NOT NULL,
  channel_id  TEXT NOT NULL,
  deep_link   TEXT NOT NULL,
  nonce       TEXT NOT NULL UNIQUE,
  signature   TEXT NOT NULL,
  max_uses    INTEGER NOT NULL CHECK (typeof(max_uses) = 'integer' AND max_uses >= 1 AND max_uses <= 64),
  uses_count  INTEGER NOT NULL DEFAULT 0 CHECK (typeof(uses_count) = 'integer' AND uses_count >= 0 AND uses_count <= max_uses),
  status      TEXT NOT NULL CHECK (status IN ('ACTIVE', 'EXHAUSTED', 'REVOKED', 'EXPIRED')),
  expires_at  TEXT NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_party_invites_match
  ON party_invites (match_id, status);

CREATE TABLE IF NOT EXISTS leaderboard_scores (
  seq            INTEGER PRIMARY KEY AUTOINCREMENT,
  id             TEXT NOT NULL UNIQUE,
  game_id        TEXT NOT NULL REFERENCES ugc_games(id),
  match_id       TEXT NOT NULL REFERENCES matches(id),
  player_id      TEXT NOT NULL,
  score          INTEGER NOT NULL CHECK (typeof(score) = 'integer'),
  duration_ms    INTEGER NOT NULL CHECK (typeof(duration_ms) = 'integer'),
  nonce          TEXT NOT NULL UNIQUE,
  client_digest  TEXT NOT NULL,
  verdict        TEXT NOT NULL CHECK (verdict IN (
    'ACCEPTED',
    'REJECTED_GAME_TAKEN_DOWN',
    'REJECTED_NOT_PARTICIPANT',
    'REJECTED_NEGATIVE_OR_NON_INTEGER',
    'REJECTED_EXCEEDS_MAX_SCORE',
    'REJECTED_DURATION_TOO_SHORT',
    'REJECTED_VELOCITY_EXCEEDED',
    'REJECTED_INVALID_ATTESTATION',
    'REJECTED_REPLAY'
  )),
  reason         TEXT NOT NULL DEFAULT '',
  submitted_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_leaderboard_rank
  ON leaderboard_scores (game_id, verdict, score DESC, submitted_at ASC);

CREATE TABLE IF NOT EXISTS marketplace_items (
  id          TEXT PRIMARY KEY,
  game_id     TEXT NOT NULL REFERENCES ugc_games(id),
  creator_id  TEXT NOT NULL,
  sku         TEXT NOT NULL,
  title       TEXT NOT NULL,
  item_type   TEXT NOT NULL CHECK (item_type IN ('PASS', 'COSMETIC', 'DLC', 'ACCESS')),
  price_paise INTEGER NOT NULL CHECK (typeof(price_paise) = 'integer' AND price_paise >= 0),
  currency    TEXT NOT NULL CHECK (currency = 'INR'),
  status      TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DISABLED')),
  created_at  TEXT NOT NULL,
  UNIQUE (game_id, sku)
);

CREATE TABLE IF NOT EXISTS marketplace_entitlements (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  id              TEXT NOT NULL UNIQUE,
  receipt_id      TEXT NOT NULL UNIQUE,
  receipt_hash    TEXT NOT NULL,
  quantpay_tx_id  TEXT NOT NULL UNIQUE,
  player_id       TEXT NOT NULL,
  game_id         TEXT NOT NULL REFERENCES ugc_games(id),
  item_id         TEXT NOT NULL REFERENCES marketplace_items(id),
  amount_paise    INTEGER NOT NULL CHECK (typeof(amount_paise) = 'integer' AND amount_paise >= 0),
  currency        TEXT NOT NULL CHECK (currency = 'INR'),
  status          TEXT NOT NULL CHECK (status IN ('GRANTED', 'REVOKED')),
  granted_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_entitlements_player
  ON marketplace_entitlements (player_id, game_id, status);

CREATE TRIGGER IF NOT EXISTS trg_ugc_mod_events_no_update
  BEFORE UPDATE ON ugc_moderation_events
  BEGIN SELECT RAISE(ABORT, 'ugc_moderation_events is append-only'); END;

CREATE TRIGGER IF NOT EXISTS trg_ugc_mod_events_no_delete
  BEFORE DELETE ON ugc_moderation_events
  BEGIN SELECT RAISE(ABORT, 'ugc_moderation_events is append-only'); END;

CREATE TRIGGER IF NOT EXISTS trg_leaderboard_no_update
  BEFORE UPDATE ON leaderboard_scores
  BEGIN SELECT RAISE(ABORT, 'leaderboard_scores is append-only'); END;

CREATE TRIGGER IF NOT EXISTS trg_leaderboard_no_delete
  BEFORE DELETE ON leaderboard_scores
  BEGIN SELECT RAISE(ABORT, 'leaderboard_scores is append-only'); END;
`;

export function openGameHubStore(dbPath) {
  if (dbPath !== ":memory:") {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA synchronous = FULL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA busy_timeout = 5000;");
  db.exec(SCHEMA);

  let inTx = false;
  function transaction(fn) {
    if (inTx) {
      return fn();
    }
    inTx = true;
    db.exec("BEGIN IMMEDIATE;");
    try {
      const result = fn();
      db.exec("COMMIT;");
      return result;
    } catch (err) {
      try {
        db.exec("ROLLBACK;");
      } catch {
        // Ignore rollback failure when statement already aborted.
      }
      throw err;
    } finally {
      inTx = false;
    }
  }

  function journalMode() {
    const row = db.prepare("PRAGMA journal_mode;").get();
    return row ? String(Object.values(row)[0]).toLowerCase() : "unknown";
  }

  function close() {
    db.close();
  }

  return {
    db,
    dbPath,
    transaction,
    journalMode,
    close,
  };
}
