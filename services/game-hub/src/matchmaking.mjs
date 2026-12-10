/**
 * QuantMax Multiplayer Matchmaking & QuantChat Party Invites.
 *
 * Deep-link contract for QuantChat:
 *   quantchat://max/join/<match_id>?invite=<invite_id>&nonce=<nonce>&sig=<hmac_hex>
 */

import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { HttpError, assertNonEmptyString, assertSafeInt } from "./errors.mjs";
import { assertGameActive } from "./ugc.mjs";

const ALLOWED_BACKENDS = new Set(["nakama", "colyseus"]);
const DEEP_LINK_PREFIX = "quantchat://max/join/";

function signInvitePayload({ inviteId, matchId, gameId, inviterId, channelId, nonce, expiresAt }, secret) {
  const canonical = `${inviteId}|${matchId}|${gameId}|${inviterId}|${channelId}|${nonce}|${expiresAt}`;
  return createHmac("sha256", secret).update(canonical).digest("hex");
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function mapMatchRow(store, row) {
  if (!row) return null;
  const players = store.db
    .prepare("SELECT player_id, role, joined_at FROM match_players WHERE match_id = ? ORDER BY joined_at ASC")
    .all(row.id)
    .map((p) => ({
      playerId: p.player_id,
      role: p.role,
      joinedAt: p.joined_at,
    }));

  return {
    id: row.id,
    gameId: row.game_id,
    hostPlayerId: row.host_player_id,
    backend: row.backend,
    region: row.region,
    mode: row.mode,
    maxPlayers: row.max_players,
    status: row.status,
    startedAtMs: row.started_at_ms,
    endedAtMs: row.ended_at_ms,
    players,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapInviteRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    matchId: row.match_id,
    gameId: row.game_id,
    inviterId: row.inviter_id,
    channelId: row.channel_id,
    deepLink: row.deep_link,
    nonce: row.nonce,
    signature: row.signature,
    maxUses: row.max_uses,
    usesCount: row.uses_count,
    status: row.status,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}

export function getMatch(store, matchId) {
  const row = store.db.prepare("SELECT * FROM matches WHERE id = ?").get(matchId);
  return mapMatchRow(store, row);
}

export function createMatch(store, input, now = new Date()) {
  if (!input || typeof input !== "object") {
    throw new HttpError(400, "INVALID_BODY", "Match payload must be an object");
  }
  const gameId = assertNonEmptyString(input.gameId, "gameId", 64);
  const hostPlayerId = assertNonEmptyString(input.hostPlayerId, "hostPlayerId", 120);
  const backend = assertNonEmptyString(input.backend || "nakama", "backend", 32).toLowerCase();
  if (!ALLOWED_BACKENDS.has(backend)) {
    throw new HttpError(400, "UNSUPPORTED_BACKEND", `Backend must be 'nakama' or 'colyseus'`);
  }
  const region = assertNonEmptyString(input.region || "ap-south-1", "region", 32);
  const mode = assertNonEmptyString(input.mode || "standard", "mode", 64);
  const maxPlayers = assertSafeInt(input.maxPlayers ?? 8, "maxPlayers", { min: 2, max: 64 });

  const nowIso = now.toISOString();
  const matchId = `mch_${randomUUID().replace(/-/g, "").slice(0, 16)}`;

  return store.transaction(() => {
    assertGameActive(store, gameId);

    store.db
      .prepare(
        `INSERT INTO matches (
          id, game_id, host_player_id, backend, region, mode, max_players,
          status, started_at_ms, ended_at_ms, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', NULL, NULL, ?, ?)`
      )
      .run(matchId, gameId, hostPlayerId, backend, region, mode, maxPlayers, nowIso, nowIso);

    store.db
      .prepare(
        `INSERT INTO match_players (match_id, player_id, role, joined_at)
         VALUES (?, ?, 'HOST', ?)`
      )
      .run(matchId, hostPlayerId, nowIso);

    return getMatch(store, matchId);
  });
}

export function joinMatch(store, { matchId, playerId }, now = new Date()) {
  const cleanMatchId = assertNonEmptyString(matchId, "matchId", 64);
  const cleanPlayerId = assertNonEmptyString(playerId, "playerId", 120);
  const nowIso = now.toISOString();

  return store.transaction(() => {
    const match = getMatch(store, cleanMatchId);
    if (!match) {
      throw new HttpError(404, "MATCH_NOT_FOUND", `Match '${cleanMatchId}' not found`);
    }
    assertGameActive(store, match.gameId);

    if (match.status !== "OPEN") {
      throw new HttpError(409, "MATCH_NOT_OPEN", `Match '${cleanMatchId}' is '${match.status}' and cannot be joined`);
    }

    const already = match.players.some((p) => p.playerId === cleanPlayerId);
    if (already) {
      return { match, joined: false };
    }

    if (match.players.length >= match.maxPlayers) {
      throw new HttpError(409, "MATCH_FULL", `Match '${cleanMatchId}' has reached capacity (${match.maxPlayers})`);
    }

    store.db
      .prepare(
        `INSERT INTO match_players (match_id, player_id, role, joined_at)
         VALUES (?, ?, 'MEMBER', ?)`
      )
      .run(cleanMatchId, cleanPlayerId, nowIso);

    store.db.prepare("UPDATE matches SET updated_at = ? WHERE id = ?").run(nowIso, cleanMatchId);

    return { match: getMatch(store, cleanMatchId), joined: true };
  });
}

export function startMatch(store, { matchId, hostPlayerId }, now = new Date()) {
  const cleanMatchId = assertNonEmptyString(matchId, "matchId", 64);
  const cleanHostId = assertNonEmptyString(hostPlayerId, "hostPlayerId", 120);
  const nowIso = now.toISOString();
  const nowMs = now.getTime();

  return store.transaction(() => {
    const match = getMatch(store, cleanMatchId);
    if (!match) {
      throw new HttpError(404, "MATCH_NOT_FOUND", `Match '${cleanMatchId}' not found`);
    }
    assertGameActive(store, match.gameId);
    if (match.hostPlayerId !== cleanHostId) {
      throw new HttpError(403, "HOST_REQUIRED", "Only the match host may start the match");
    }
    if (match.status !== "OPEN") {
      throw new HttpError(409, "INVALID_MATCH_STATE", `Cannot start match in state '${match.status}'`);
    }

    store.db
      .prepare("UPDATE matches SET status = 'IN_PROGRESS', started_at_ms = ?, updated_at = ? WHERE id = ?")
      .run(nowMs, nowIso, cleanMatchId);

    return getMatch(store, cleanMatchId);
  });
}

export function completeMatch(store, { matchId, hostPlayerId }, now = new Date()) {
  const cleanMatchId = assertNonEmptyString(matchId, "matchId", 64);
  const cleanHostId = assertNonEmptyString(hostPlayerId, "hostPlayerId", 120);
  const nowIso = now.toISOString();
  const nowMs = now.getTime();

  return store.transaction(() => {
    const match = getMatch(store, cleanMatchId);
    if (!match) {
      throw new HttpError(404, "MATCH_NOT_FOUND", `Match '${cleanMatchId}' not found`);
    }
    if (match.hostPlayerId !== cleanHostId) {
      throw new HttpError(403, "HOST_REQUIRED", "Only the match host may complete the match");
    }
    if (match.status !== "IN_PROGRESS" && match.status !== "OPEN") {
      throw new HttpError(409, "INVALID_MATCH_STATE", `Cannot complete match in state '${match.status}'`);
    }

    store.db
      .prepare(
        "UPDATE matches SET status = 'COMPLETED', started_at_ms = COALESCE(started_at_ms, ?), ended_at_ms = ?, updated_at = ? WHERE id = ?"
      )
      .run(nowMs, nowMs, nowIso, cleanMatchId);

    return getMatch(store, cleanMatchId);
  });
}

export function parseQuantChatDeepLink(deepLink) {
  if (typeof deepLink !== "string" || !deepLink.startsWith(DEEP_LINK_PREFIX)) {
    throw new HttpError(
      400,
      "INVALID_DEEP_LINK",
      `Deep-link must start with '${DEEP_LINK_PREFIX}<match_id>'`
    );
  }
  const rest = deepLink.slice(DEEP_LINK_PREFIX.length);
  const [matchId, queryStr = ""] = rest.split("?");
  if (!matchId || matchId.includes("/")) {
    throw new HttpError(400, "INVALID_DEEP_LINK", "Deep-link missing valid match_id segment");
  }
  const params = new URLSearchParams(queryStr);
  const inviteId = params.get("invite");
  const nonce = params.get("nonce");
  const sig = params.get("sig");
  if (!inviteId || !nonce || !sig) {
    throw new HttpError(400, "INVALID_DEEP_LINK", "Deep-link must include invite, nonce, and sig query parameters");
  }
  return { matchId, inviteId, nonce, sig };
}

export function createPartyInvite(
  store,
  { matchId, inviterId, channelId, maxUses = 4, ttlSeconds = 900, inviteSecret },
  now = new Date()
) {
  const cleanMatchId = assertNonEmptyString(matchId, "matchId", 64);
  const cleanInviterId = assertNonEmptyString(inviterId, "inviterId", 120);
  const cleanChannelId = assertNonEmptyString(channelId, "channelId", 120);
  const cleanMaxUses = assertSafeInt(maxUses, "maxUses", { min: 1, max: 64 });
  const cleanTtl = assertSafeInt(ttlSeconds, "ttlSeconds", { min: 30, max: 86400 });

  const nowIso = now.toISOString();
  const expiresAt = new Date(now.getTime() + cleanTtl * 1000).toISOString();
  const inviteId = `inv_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const nonce = randomBytes(16).toString("hex");

  return store.transaction(() => {
    const match = getMatch(store, cleanMatchId);
    if (!match) {
      throw new HttpError(404, "MATCH_NOT_FOUND", `Match '${cleanMatchId}' not found`);
    }
    assertGameActive(store, match.gameId);

    if (match.status !== "OPEN") {
      throw new HttpError(409, "MATCH_NOT_OPEN", `Cannot invite players to match in state '${match.status}'`);
    }

    const isMember = match.players.some((p) => p.playerId === cleanInviterId);
    if (!isMember) {
      throw new HttpError(403, "INVITER_NOT_IN_MATCH", "Only current match participants can create party invites");
    }

    const signature = signInvitePayload(
      {
        inviteId,
        matchId: cleanMatchId,
        gameId: match.gameId,
        inviterId: cleanInviterId,
        channelId: cleanChannelId,
        nonce,
        expiresAt,
      },
      inviteSecret
    );

    const deepLink = `${DEEP_LINK_PREFIX}${cleanMatchId}?invite=${encodeURIComponent(inviteId)}&nonce=${encodeURIComponent(nonce)}&sig=${encodeURIComponent(signature)}`;

    store.db
      .prepare(
        `INSERT INTO party_invites (
          id, match_id, game_id, inviter_id, channel_id, deep_link,
          nonce, signature, max_uses, uses_count, status, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'ACTIVE', ?, ?)`
      )
      .run(
        inviteId,
        cleanMatchId,
        match.gameId,
        cleanInviterId,
        cleanChannelId,
        deepLink,
        nonce,
        signature,
        cleanMaxUses,
        expiresAt,
        nowIso
      );

    const row = store.db.prepare("SELECT * FROM party_invites WHERE id = ?").get(inviteId);
    return mapInviteRow(row);
  });
}

export function acceptPartyInvite(store, { deepLink, playerId, inviteSecret }, now = new Date()) {
  const cleanPlayerId = assertNonEmptyString(playerId, "playerId", 120);
  const parsed = parseQuantChatDeepLink(deepLink);
  const nowIso = now.toISOString();

  return store.transaction(() => {
    const row = store.db.prepare("SELECT * FROM party_invites WHERE id = ?").get(parsed.inviteId);
    if (!row) {
      throw new HttpError(404, "INVITE_NOT_FOUND", `Party invite '${parsed.inviteId}' not found`);
    }
    if (row.match_id !== parsed.matchId || row.nonce !== parsed.nonce) {
      throw new HttpError(403, "INVITE_TAMPERED", "Deep-link parameters do not match recorded invite");
    }

    const expectedSig = signInvitePayload(
      {
        inviteId: row.id,
        matchId: row.match_id,
        gameId: row.game_id,
        inviterId: row.inviter_id,
        channelId: row.channel_id,
        nonce: row.nonce,
        expiresAt: row.expires_at,
      },
      inviteSecret
    );

    if (!timingSafeHexEqual(parsed.sig, expectedSig) || !timingSafeHexEqual(row.signature, expectedSig)) {
      throw new HttpError(403, "INVALID_INVITE_SIGNATURE", "QuantChat party invite attestation signature invalid");
    }

    assertGameActive(store, row.game_id);

    if (row.status === "REVOKED") {
      throw new HttpError(410, "INVITE_REVOKED", "Party invite has been revoked");
    }
    if (row.status === "EXHAUSTED" || row.uses_count >= row.max_uses) {
      throw new HttpError(410, "INVITE_EXHAUSTED", "Party invite usage limit reached");
    }
    if (Date.parse(row.expires_at) <= now.getTime()) {
      store.db.prepare("UPDATE party_invites SET status = 'EXPIRED' WHERE id = ?").run(row.id);
      throw new HttpError(410, "INVITE_EXPIRED", "Party invite has expired");
    }

    const match = getMatch(store, row.match_id);
    if (!match || match.status !== "OPEN") {
      throw new HttpError(409, "MATCH_NOT_OPEN", `Match '${row.match_id}' is no longer open for joining`);
    }

    const already = match.players.some((p) => p.playerId === cleanPlayerId);
    if (!already) {
      if (match.players.length >= match.maxPlayers) {
        throw new HttpError(409, "MATCH_FULL", `Match '${row.match_id}' has reached capacity (${match.maxPlayers})`);
      }
      store.db
        .prepare("INSERT INTO match_players (match_id, player_id, role, joined_at) VALUES (?, ?, 'MEMBER', ?)")
        .run(row.match_id, cleanPlayerId, nowIso);

      const nextUses = row.uses_count + 1;
      const nextStatus = nextUses >= row.max_uses ? "EXHAUSTED" : "ACTIVE";
      store.db
        .prepare("UPDATE party_invites SET uses_count = ?, status = ? WHERE id = ?")
        .run(nextUses, nextStatus, row.id);
      store.db.prepare("UPDATE matches SET updated_at = ? WHERE id = ?").run(nowIso, row.match_id);
    }

    const updatedInvite = store.db.prepare("SELECT * FROM party_invites WHERE id = ?").get(row.id);
    return {
      invite: mapInviteRow(updatedInvite),
      match: getMatch(store, row.match_id),
      joined: !already,
    };
  });
}

export function revokePartyInvite(store, { inviteId, actorId }) {
  const cleanInviteId = assertNonEmptyString(inviteId, "inviteId", 64);
  const cleanActorId = assertNonEmptyString(actorId, "actorId", 120);

  return store.transaction(() => {
    const row = store.db.prepare("SELECT * FROM party_invites WHERE id = ?").get(cleanInviteId);
    if (!row) {
      throw new HttpError(404, "INVITE_NOT_FOUND", `Party invite '${cleanInviteId}' not found`);
    }
    const match = getMatch(store, row.match_id);
    if (row.inviter_id !== cleanActorId && match?.hostPlayerId !== cleanActorId) {
      throw new HttpError(403, "FORBIDDEN", "Only the inviter or match host may revoke this invite");
    }
    store.db.prepare("UPDATE party_invites SET status = 'REVOKED' WHERE id = ?").run(cleanInviteId);
    return mapInviteRow(store.db.prepare("SELECT * FROM party_invites WHERE id = ?").get(cleanInviteId));
  });
}
