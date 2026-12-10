-- QuantMax PostgreSQL Schema (db/001_max_schema.sql)
-- Standalone isolated schema `quant_max` (ADR-031, zero cross-schema FKs).
-- Strictly integer minor units (paise via BIGINT) & integer scores/durations — zero floating-point columns.
-- Mirrors the runtime SQLite WAL contract in services/game-hub/src/store.mjs.

CREATE SCHEMA IF NOT EXISTS quant_max;

CREATE TABLE IF NOT EXISTS quant_max.ugc_games (
  id                      TEXT PRIMARY KEY,
  slug                    TEXT NOT NULL UNIQUE,
  title                   TEXT NOT NULL,
  creator_id              TEXT NOT NULL,
  engine                  TEXT NOT NULL CHECK (engine IN ('godot-4')),
  version                 TEXT NOT NULL,
  package_sha256          TEXT NOT NULL CHECK (char_length(package_sha256) = 64),
  creator_public_key_pem  TEXT NOT NULL,
  manifest_signature_b64  TEXT NOT NULL,
  age_rating              TEXT NOT NULL CHECK (age_rating IN ('E', 'E10+', 'T', 'M')),
  permissions_json        JSONB NOT NULL DEFAULT '[]'::jsonb,
  https_allowlist_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
  resource_budget_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
  max_score_per_match     BIGINT NOT NULL CHECK (max_score_per_match > 0),
  min_match_duration_ms   BIGINT NOT NULL CHECK (min_match_duration_ms >= 1000),
  max_score_rate_per_sec  BIGINT NOT NULL CHECK (max_score_rate_per_sec > 0),
  status                  TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'TAKEN_DOWN')),
  takedown_reason         TEXT NOT NULL DEFAULT '',
  takedown_by             TEXT NOT NULL DEFAULT '',
  takedown_at             TIMESTAMPTZ,
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_max_ugc_games_status
  ON quant_max.ugc_games (status, age_rating, created_at DESC);

CREATE TABLE IF NOT EXISTS quant_max.ugc_moderation_events (
  seq          BIGSERIAL PRIMARY KEY,
  id           TEXT NOT NULL UNIQUE,
  game_id      TEXT NOT NULL REFERENCES quant_max.ugc_games(id),
  action       TEXT NOT NULL CHECK (action IN ('PUBLISH', 'SUSPEND', 'TAKEDOWN', 'SANDBOX_REJECT')),
  actor_id     TEXT NOT NULL,
  reason       TEXT NOT NULL DEFAULT '',
  details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_max_mod_events_game
  ON quant_max.ugc_moderation_events (game_id, seq);

CREATE TABLE IF NOT EXISTS quant_max.matches (
  id              TEXT PRIMARY KEY,
  game_id         TEXT NOT NULL REFERENCES quant_max.ugc_games(id),
  host_player_id  TEXT NOT NULL,
  backend         TEXT NOT NULL CHECK (backend IN ('nakama', 'colyseus')),
  region          TEXT NOT NULL,
  mode            TEXT NOT NULL,
  max_players     INTEGER NOT NULL CHECK (max_players >= 2 AND max_players <= 64),
  status          TEXT NOT NULL CHECK (status IN ('OPEN', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED', 'TERMINATED_BY_TAKEDOWN')),
  started_at_ms   BIGINT,
  ended_at_ms     BIGINT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_max_matches_game_status
  ON quant_max.matches (game_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS quant_max.match_players (
  match_id   TEXT NOT NULL REFERENCES quant_max.matches(id),
  player_id  TEXT NOT NULL,
  role       TEXT NOT NULL CHECK (role IN ('HOST', 'MEMBER')),
  joined_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (match_id, player_id)
);

CREATE TABLE IF NOT EXISTS quant_max.party_invites (
  id          TEXT PRIMARY KEY,
  match_id    TEXT NOT NULL REFERENCES quant_max.matches(id),
  game_id     TEXT NOT NULL REFERENCES quant_max.ugc_games(id),
  inviter_id  TEXT NOT NULL,
  channel_id  TEXT NOT NULL,
  deep_link   TEXT NOT NULL,
  nonce       TEXT NOT NULL UNIQUE,
  signature   TEXT NOT NULL,
  max_uses    INTEGER NOT NULL CHECK (max_uses >= 1 AND max_uses <= 64),
  uses_count  INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
  status      TEXT NOT NULL CHECK (status IN ('ACTIVE', 'EXHAUSTED', 'REVOKED', 'EXPIRED')),
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_max_invites_match
  ON quant_max.party_invites (match_id, status);

CREATE TABLE IF NOT EXISTS quant_max.leaderboard_scores (
  seq            BIGSERIAL PRIMARY KEY,
  id             TEXT NOT NULL UNIQUE,
  game_id        TEXT NOT NULL REFERENCES quant_max.ugc_games(id),
  match_id       TEXT NOT NULL REFERENCES quant_max.matches(id),
  player_id      TEXT NOT NULL,
  score          BIGINT NOT NULL,
  duration_ms    BIGINT NOT NULL,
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
  submitted_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_max_leaderboard_rank
  ON quant_max.leaderboard_scores (game_id, verdict, score DESC, submitted_at ASC);

CREATE TABLE IF NOT EXISTS quant_max.marketplace_items (
  id          TEXT PRIMARY KEY,
  game_id     TEXT NOT NULL REFERENCES quant_max.ugc_games(id),
  creator_id  TEXT NOT NULL,
  sku         TEXT NOT NULL,
  title       TEXT NOT NULL,
  item_type   TEXT NOT NULL CHECK (item_type IN ('PASS', 'COSMETIC', 'DLC', 'ACCESS')),
  price_paise BIGINT NOT NULL CHECK (price_paise >= 0),
  currency    TEXT NOT NULL CHECK (currency = 'INR'),
  status      TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DISABLED')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (game_id, sku)
);

CREATE TABLE IF NOT EXISTS quant_max.marketplace_entitlements (
  seq             BIGSERIAL PRIMARY KEY,
  id              TEXT NOT NULL UNIQUE,
  receipt_id      TEXT NOT NULL UNIQUE,
  receipt_hash    TEXT NOT NULL,
  quantpay_tx_id  TEXT NOT NULL UNIQUE,
  player_id       TEXT NOT NULL,
  game_id         TEXT NOT NULL REFERENCES quant_max.ugc_games(id),
  item_id         TEXT NOT NULL REFERENCES quant_max.marketplace_items(id),
  amount_paise    BIGINT NOT NULL CHECK (amount_paise >= 0),
  currency        TEXT NOT NULL CHECK (currency = 'INR'),
  status          TEXT NOT NULL CHECK (status IN ('GRANTED', 'REVOKED')),
  granted_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_max_entitlements_player
  ON quant_max.marketplace_entitlements (player_id, game_id, status);

-- Append-only immutability enforcement for moderation and leaderboard audit logs.
CREATE OR REPLACE FUNCTION quant_max.forbid_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'Table %.% is append-only and cannot be modified', TG_TABLE_SCHEMA, TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_quant_max_mod_events_no_update ON quant_max.ugc_moderation_events;
CREATE TRIGGER trg_quant_max_mod_events_no_update
  BEFORE UPDATE OR DELETE ON quant_max.ugc_moderation_events
  FOR EACH ROW EXECUTE FUNCTION quant_max.forbid_mutation();

DROP TRIGGER IF EXISTS trg_quant_max_leaderboard_no_update ON quant_max.leaderboard_scores;
CREATE TRIGGER trg_quant_max_leaderboard_no_update
  BEFORE UPDATE OR DELETE ON quant_max.leaderboard_scores
  FOR EACH ROW EXECUTE FUNCTION quant_max.forbid_mutation();

-- Fail-closed creator & player Row-Level Security scaffolding (ADR-025)
ALTER TABLE quant_max.ugc_games ENABLE ROW LEVEL SECURITY;
ALTER TABLE quant_max.marketplace_entitlements ENABLE ROW LEVEL SECURITY;

CREATE POLICY quant_max_creator_isolation ON quant_max.ugc_games
  USING (creator_id = current_setting('app.current_creator_id', true));

CREATE POLICY quant_max_player_entitlement_isolation ON quant_max.marketplace_entitlements
  USING (player_id = current_setting('app.current_player_id', true));
