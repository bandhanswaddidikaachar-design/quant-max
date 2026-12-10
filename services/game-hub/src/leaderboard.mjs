/**
 * QuantMax Anti-Tamper Leaderboard Score Validation & Ranking.
 *
 * Validates every score submission against:
 *   1. Active UGC game status (taken-down games cannot accept scores)
 *   2. Registered match participant membership
 *   3. Single-use nonce replay protection
 *   4. Timing-safe HMAC-SHA256 match attestation digest
 *   5. Safe non-negative integer score & positive duration
 *   6. Game-manifest upper score ceiling (max_score_per_match)
 *   7. Minimum elapsed duration floor (min_match_duration_ms)
 *   8. Pure-integer score velocity ceiling (score * 1000 <= max_score_rate_per_sec * duration_ms)
 *
 * All accepted and rejected attempts (with safe integer payload) are persisted
 * into append-only leaderboard_scores for anti-cheat auditability.
 */

import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { HttpError, assertNonEmptyString, assertSafeInt } from "./errors.mjs";
import { getGame } from "./ugc.mjs";
import { getMatch } from "./matchmaking.mjs";

export function signScoreAttestation({ gameId, matchId, playerId, score, durationMs, nonce }, secret) {
  const canonical = `${gameId}|${matchId}|${playerId}|${score}|${durationMs}|${nonce}`;
  return createHmac("sha256", secret).update(canonical).digest("hex");
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function recordScoreAttempt(store, entry) {
  const id = `scr_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  store.db
    .prepare(
      `INSERT INTO leaderboard_scores (
        id, game_id, match_id, player_id, score, duration_ms,
        nonce, client_digest, verdict, reason, submitted_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      id,
      entry.gameId,
      entry.matchId,
      entry.playerId,
      entry.score,
      entry.durationMs,
      entry.nonce,
      entry.clientDigest,
      entry.verdict,
      entry.reason,
      entry.submittedAt
    );

  return {
    id,
    ...entry,
  };
}

export function submitScore(store, input, attestationSecret, now = new Date()) {
  if (!input || typeof input !== "object") {
    throw new HttpError(400, "INVALID_BODY", "Score payload must be an object");
  }
  const gameId = assertNonEmptyString(input.gameId, "gameId", 64);
  const matchId = assertNonEmptyString(input.matchId, "matchId", 64);
  const playerId = assertNonEmptyString(input.playerId, "playerId", 120);
  const nonce = assertNonEmptyString(input.nonce, "nonce", 128);
  const clientDigest = assertNonEmptyString(input.attestationDigest, "attestationDigest", 128);

  if (typeof input.score !== "number" || !Number.isSafeInteger(input.score)) {
    throw new HttpError(
      400,
      "REJECTED_NEGATIVE_OR_NON_INTEGER",
      "Score must be a safe integer"
    );
  }
  if (typeof input.durationMs !== "number" || !Number.isSafeInteger(input.durationMs)) {
    throw new HttpError(
      400,
      "REJECTED_NEGATIVE_OR_NON_INTEGER",
      "durationMs must be a safe integer"
    );
  }

  const score = input.score;
  const durationMs = input.durationMs;
  const submittedAt = now.toISOString();

  return store.transaction(() => {
    const game = getGame(store, gameId);
    if (!game) {
      throw new HttpError(404, "GAME_NOT_FOUND", `UGC game '${gameId}' not found`);
    }
    const match = getMatch(store, matchId);
    if (!match || match.gameId !== gameId) {
      throw new HttpError(404, "MATCH_NOT_FOUND", `Match '${matchId}' for game '${gameId}' not found`);
    }

    // Check replay before inserting (nonce is UNIQUE).
    const existingNonce = store.db
      .prepare("SELECT id, verdict FROM leaderboard_scores WHERE nonce = ?")
      .get(nonce);
    if (existingNonce) {
      return {
        accepted: false,
        statusCode: 409,
        verdict: "REJECTED_REPLAY",
        reason: `Score nonce '${nonce}' has already been submitted`,
        existingSubmissionId: existingNonce.id,
      };
    }

    let verdict = "ACCEPTED";
    let reason = "Score passed attestation and anti-tamper bounds";
    let statusCode = 201;

    const isParticipant = match.players.some((p) => p.playerId === playerId);
    const expectedDigest = signScoreAttestation(
      { gameId, matchId, playerId, score, durationMs, nonce },
      attestationSecret
    );

    if (game.status !== "ACTIVE") {
      verdict = "REJECTED_GAME_TAKEN_DOWN";
      reason = `Game '${gameId}' is ${game.status}`;
      statusCode = 403;
    } else if (!isParticipant) {
      verdict = "REJECTED_NOT_PARTICIPANT";
      reason = `Player '${playerId}' is not a participant in match '${matchId}'`;
      statusCode = 403;
    } else if (!timingSafeHexEqual(clientDigest, expectedDigest)) {
      verdict = "REJECTED_INVALID_ATTESTATION";
      reason = "HMAC-SHA256 match score attestation signature mismatch";
      statusCode = 403;
    } else if (score < 0 || durationMs <= 0) {
      verdict = "REJECTED_NEGATIVE_OR_NON_INTEGER";
      reason = "Score must be >= 0 and durationMs must be > 0";
      statusCode = 422;
    } else if (score > game.leaderboardBounds.maxScorePerMatch) {
      verdict = "REJECTED_EXCEEDS_MAX_SCORE";
      reason = `Score ${score} exceeds game cap ${game.leaderboardBounds.maxScorePerMatch}`;
      statusCode = 422;
    } else if (durationMs < game.leaderboardBounds.minMatchDurationMs) {
      verdict = "REJECTED_DURATION_TOO_SHORT";
      reason = `Match duration ${durationMs}ms below minimum ${game.leaderboardBounds.minMatchDurationMs}ms`;
      statusCode = 422;
    } else if (BigInt(score) * 1000n > BigInt(game.leaderboardBounds.maxScoreRatePerSec) * BigInt(durationMs)) {
      verdict = "REJECTED_VELOCITY_EXCEEDED";
      reason = `Score velocity exceeds cap ${game.leaderboardBounds.maxScoreRatePerSec} pts/sec over ${durationMs}ms`;
      statusCode = 422;
    }

    const record = recordScoreAttempt(store, {
      gameId,
      matchId,
      playerId,
      score,
      durationMs,
      nonce,
      clientDigest,
      verdict,
      reason,
      submittedAt,
    });

    return {
      accepted: verdict === "ACCEPTED",
      statusCode,
      verdict,
      reason,
      submission: record,
    };
  });
}

export function getLeaderboard(store, { gameId, limit = 50 }) {
  const cleanGameId = assertNonEmptyString(gameId, "gameId", 64);
  const cleanLimit = assertSafeInt(limit, "limit", { min: 1, max: 200 });
  const game = getGame(store, cleanGameId);
  if (!game) {
    throw new HttpError(404, "GAME_NOT_FOUND", `UGC game '${cleanGameId}' not found`);
  }

  // Best accepted score per player, ordered by highest score then earliest submission.
  const rows = store.db
    .prepare(
      `SELECT player_id, MAX(score) AS best_score, MIN(submitted_at) AS achieved_at, COUNT(*) AS accepted_runs
       FROM leaderboard_scores
       WHERE game_id = ? AND verdict = 'ACCEPTED'
       GROUP BY player_id
       ORDER BY best_score DESC, achieved_at ASC
       LIMIT ?`
    )
    .all(cleanGameId, cleanLimit);

  return {
    gameId: cleanGameId,
    gameStatus: game.status,
    bounds: game.leaderboardBounds,
    entries: rows.map((row, idx) => ({
      rank: idx + 1,
      playerId: row.player_id,
      bestScore: row.best_score,
      achievedAt: row.achieved_at,
      acceptedRuns: row.accepted_runs,
    })),
  };
}

export function listScoreAudit(store, gameId) {
  const rows = store.db
    .prepare("SELECT * FROM leaderboard_scores WHERE game_id = ? ORDER BY seq ASC")
    .all(gameId);
  return rows.map((r) => ({
    seq: r.seq,
    id: r.id,
    gameId: r.game_id,
    matchId: r.match_id,
    playerId: r.player_id,
    score: r.score,
    durationMs: r.duration_ms,
    nonce: r.nonce,
    verdict: r.verdict,
    reason: r.reason,
    submittedAt: r.submitted_at,
  }));
}
