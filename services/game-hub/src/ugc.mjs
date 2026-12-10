/**
 * QuantMax UGC Game Manifest Registry & Instant Takedown Kill-Switch.
 */

import { randomUUID } from "node:crypto";
import { HttpError, assertNonEmptyString } from "./errors.mjs";
import { validateAndVerifyUgcSubmission } from "./sandbox.mjs";

function mapGameRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    slug: row.slug,
    title: row.title,
    creatorId: row.creator_id,
    engine: row.engine,
    version: row.version,
    packageSha256: row.package_sha256,
    creatorPublicKeyPem: row.creator_public_key_pem,
    manifestSignatureB64: row.manifest_signature_b64,
    ageRating: row.age_rating,
    permissions: JSON.parse(row.permissions_json),
    httpsAllowlist: JSON.parse(row.https_allowlist_json),
    resourceBudget: JSON.parse(row.resource_budget_json),
    leaderboardBounds: {
      maxScorePerMatch: row.max_score_per_match,
      minMatchDurationMs: row.min_match_duration_ms,
      maxScoreRatePerSec: row.max_score_rate_per_sec,
    },
    status: row.status,
    takedownReason: row.takedown_reason,
    takedownBy: row.takedown_by,
    takedownAt: row.takedown_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function publishGame(store, input, now = new Date()) {
  const { manifest, creatorPublicKeyPem, manifestSignatureB64 } = validateAndVerifyUgcSubmission(input);
  const nowIso = now.toISOString();
  const gameId = `ugc_${randomUUID().replace(/-/g, "").slice(0, 16)}`;

  return store.transaction(() => {
    const existing = store.db.prepare("SELECT id FROM ugc_games WHERE slug = ?").get(manifest.slug);
    if (existing) {
      throw new HttpError(409, "GAME_SLUG_EXISTS", `UGC game slug '${manifest.slug}' is already registered`);
    }

    store.db
      .prepare(
        `INSERT INTO ugc_games (
          id, slug, title, creator_id, engine, version, package_sha256,
          creator_public_key_pem, manifest_signature_b64, age_rating,
          permissions_json, https_allowlist_json, resource_budget_json,
          max_score_per_match, min_match_duration_ms, max_score_rate_per_sec,
          status, takedown_reason, takedown_by, takedown_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', '', '', NULL, ?, ?)`
      )
      .run(
        gameId,
        manifest.slug,
        manifest.title,
        manifest.creatorId,
        manifest.engine,
        manifest.version,
        manifest.packageSha256,
        creatorPublicKeyPem,
        manifestSignatureB64,
        manifest.ageRating,
        JSON.stringify(manifest.permissions),
        JSON.stringify(manifest.httpsAllowlist),
        JSON.stringify(manifest.resourceBudget),
        manifest.leaderboardBounds.maxScorePerMatch,
        manifest.leaderboardBounds.minMatchDurationMs,
        manifest.leaderboardBounds.maxScoreRatePerSec,
        nowIso,
        nowIso
      );

    store.db
      .prepare(
        `INSERT INTO ugc_moderation_events (id, game_id, action, actor_id, reason, details_json, created_at)
         VALUES (?, ?, 'PUBLISH', ?, 'Ed25519 & sandbox verified', ?, ?)`
      )
      .run(
        `mod_${randomUUID().replace(/-/g, "").slice(0, 16)}`,
        gameId,
        manifest.creatorId,
        JSON.stringify({
          version: manifest.version,
          packageSha256: manifest.packageSha256,
          ageRating: manifest.ageRating,
          permissions: manifest.permissions,
        }),
        nowIso
      );

    return getGame(store, gameId);
  });
}

export function getGame(store, gameId) {
  const row = store.db.prepare("SELECT * FROM ugc_games WHERE id = ?").get(gameId);
  return mapGameRow(row);
}

export function listGames(store, { status, ageRating } = {}) {
  const clauses = [];
  const params = [];
  if (status) {
    clauses.push("status = ?");
    params.push(status);
  }
  if (ageRating) {
    clauses.push("age_rating = ?");
    params.push(ageRating);
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = store.db
    .prepare(`SELECT * FROM ugc_games ${where} ORDER BY created_at DESC, id ASC`)
    .all(...params);
  return rows.map(mapGameRow);
}

export function assertGameActive(store, gameId) {
  const game = getGame(store, gameId);
  if (!game) {
    throw new HttpError(404, "GAME_NOT_FOUND", `UGC game '${gameId}' not found`);
  }
  if (game.status !== "ACTIVE") {
    throw new HttpError(
      403,
      "GAME_TAKEN_DOWN",
      `UGC game '${gameId}' is ${game.status} and cannot be launched or played`,
      { gameId, status: game.status, reason: game.takedownReason }
    );
  }
  return game;
}

/**
 * Instant takedown kill-switch:
 * Atomically marks the game TAKEN_DOWN, terminates live matches, revokes all active
 * QuantChat party invites, disables marketplace listings, and appends an immutable audit event.
 */
export function takedownGame(store, { gameId, moderatorId, reason }, now = new Date()) {
  const modId = assertNonEmptyString(moderatorId, "moderatorId", 120);
  const takedownReason = assertNonEmptyString(reason, "reason", 500);
  const nowIso = now.toISOString();
  const nowMs = now.getTime();

  return store.transaction(() => {
    const game = getGame(store, gameId);
    if (!game) {
      throw new HttpError(404, "GAME_NOT_FOUND", `UGC game '${gameId}' not found`);
    }

    store.db
      .prepare(
        `UPDATE ugc_games
         SET status = 'TAKEN_DOWN', takedown_reason = ?, takedown_by = ?, takedown_at = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(takedownReason, modId, nowIso, nowIso, gameId);

    const terminatedMatches = store.db
      .prepare(
        `UPDATE matches
         SET status = 'TERMINATED_BY_TAKEDOWN', ended_at_ms = COALESCE(ended_at_ms, ?), updated_at = ?
         WHERE game_id = ? AND status IN ('OPEN', 'IN_PROGRESS')`
      )
      .run(nowMs, nowIso, gameId).changes;

    const revokedInvites = store.db
      .prepare(
        `UPDATE party_invites
         SET status = 'REVOKED'
         WHERE game_id = ? AND status = 'ACTIVE'`
      )
      .run(gameId).changes;

    const disabledItems = store.db
      .prepare(
        `UPDATE marketplace_items
         SET status = 'DISABLED'
         WHERE game_id = ? AND status = 'ACTIVE'`
      )
      .run(gameId).changes;

    const auditId = `mod_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    store.db
      .prepare(
        `INSERT INTO ugc_moderation_events (id, game_id, action, actor_id, reason, details_json, created_at)
         VALUES (?, ?, 'TAKEDOWN', ?, ?, ?, ?)`
      )
      .run(
        auditId,
        gameId,
        modId,
        takedownReason,
        JSON.stringify({
          terminatedMatches,
          revokedInvites,
          disabledItems,
        }),
        nowIso
      );

    return {
      game: getGame(store, gameId),
      killSwitch: {
        auditId,
        terminatedMatches,
        revokedInvites,
        disabledItems,
        enforcedAt: nowIso,
      },
    };
  });
}

export function listModerationEvents(store, gameId) {
  const rows = store.db
    .prepare("SELECT * FROM ugc_moderation_events WHERE game_id = ? ORDER BY seq ASC")
    .all(gameId);
  return rows.map((r) => ({
    seq: r.seq,
    id: r.id,
    gameId: r.game_id,
    action: r.action,
    actorId: r.actor_id,
    reason: r.reason,
    details: JSON.parse(r.details_json),
    createdAt: r.created_at,
  }));
}
