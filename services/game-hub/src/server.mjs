/**
 * QuantMax Game Hub HTTP Server (Zero External Dependencies — Node 24 ESM).
 */

import { createServer } from "node:http";
import { resolve } from "node:path";
import { openGameHubStore } from "./store.mjs";
import { HttpError } from "./errors.mjs";
import { publishGame, getGame, listGames, takedownGame, listModerationEvents } from "./ugc.mjs";
import {
  createMatch,
  getMatch,
  joinMatch,
  startMatch,
  completeMatch,
  createPartyInvite,
  acceptPartyInvite,
  revokePartyInvite,
} from "./matchmaking.mjs";
import { submitScore, getLeaderboard, listScoreAudit } from "./leaderboard.mjs";
import {
  createMarketplaceItem,
  listMarketplaceItems,
  grantEntitlementFromReceipt,
  listPlayerEntitlements,
} from "./marketplace.mjs";

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "x-content-type-options": "nosniff",
  });
  res.end(body);
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      throw new HttpError(413, "PAYLOAD_TOO_LARGE", "Request body exceeds 1 MiB limit");
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw new HttpError(400, "INVALID_JSON", "Request body is not valid JSON");
  }
}

export function createGameHubServer(options = {}) {
  const dbPath = options.dbPath || process.env.QUANT_MAX_DB_PATH || resolve(process.cwd(), "data/game-hub.sqlite");
  const inviteSecret =
    options.inviteSecret || process.env.QUANT_MAX_INVITE_SECRET || "quantmax-dev-invite-secret-replace-via-openbao";
  const attestationSecret =
    options.attestationSecret ||
    process.env.QUANT_MAX_ATTESTATION_SECRET ||
    "quantmax-dev-attestation-secret-replace-via-openbao";
  const quantpayWebhookSecret =
    options.quantpayWebhookSecret ||
    process.env.QUANT_MAX_QUANTPAY_SECRET ||
    "quantmax-dev-quantpay-secret-replace-via-openbao";
  const clock = typeof options.now === "function" ? options.now : () => new Date();

  const store = openGameHubStore(dbPath);

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      const method = (req.method || "GET").toUpperCase();
      const pathname = url.pathname;

      if (method === "GET" && pathname === "/healthz") {
        return sendJson(res, 200, {
          ok: true,
          service: "quant-max/game-hub",
          journalMode: store.journalMode(),
          dbPath: store.dbPath,
        });
      }

      if (method === "GET" && pathname === "/mcp") {
        return sendJson(res, 200, {
          name: "quant-max-game-hub",
          version: "0.1.0",
          capabilities: [
            "ugc.publish",
            "ugc.takedown",
            "matchmaking.lifecycle",
            "quantchat.party_invite",
            "leaderboard.anti_tamper",
            "marketplace.quantpay_entitlements",
          ],
        });
      }

      // ---- UGC Game Manifest & Moderation Registry ----
      if (method === "POST" && pathname === "/v1/ugc/games") {
        const body = await readJsonBody(req);
        const game = publishGame(store, body, clock());
        return sendJson(res, 201, { game });
      }

      if (method === "GET" && pathname === "/v1/ugc/games") {
        const games = listGames(store, {
          status: url.searchParams.get("status") || undefined,
          ageRating: url.searchParams.get("ageRating") || undefined,
        });
        return sendJson(res, 200, { games });
      }

      let match = /^\/v1\/ugc\/games\/([^/]+)$/.exec(pathname);
      if (method === "GET" && match) {
        const game = getGame(store, decodeURIComponent(match[1]));
        if (!game) throw new HttpError(404, "GAME_NOT_FOUND", "UGC game not found");
        return sendJson(res, 200, { game });
      }

      match = /^\/v1\/ugc\/games\/([^/]+)\/takedown$/.exec(pathname);
      if (method === "POST" && match) {
        const body = await readJsonBody(req);
        const result = takedownGame(
          store,
          { gameId: decodeURIComponent(match[1]), moderatorId: body.moderatorId, reason: body.reason },
          clock()
        );
        return sendJson(res, 200, result);
      }

      match = /^\/v1\/ugc\/games\/([^/]+)\/moderation-events$/.exec(pathname);
      if (method === "GET" && match) {
        const events = listModerationEvents(store, decodeURIComponent(match[1]));
        return sendJson(res, 200, { events });
      }

      // ---- Multiplayer Matchmaking & QuantChat Party Invites ----
      if (method === "POST" && pathname === "/v1/matches") {
        const body = await readJsonBody(req);
        const created = createMatch(store, body, clock());
        return sendJson(res, 201, { match: created });
      }

      match = /^\/v1\/matches\/([^/]+)$/.exec(pathname);
      if (method === "GET" && match) {
        const found = getMatch(store, decodeURIComponent(match[1]));
        if (!found) throw new HttpError(404, "MATCH_NOT_FOUND", "Match not found");
        return sendJson(res, 200, { match: found });
      }

      match = /^\/v1\/matches\/([^/]+)\/join$/.exec(pathname);
      if (method === "POST" && match) {
        const body = await readJsonBody(req);
        const result = joinMatch(
          store,
          { matchId: decodeURIComponent(match[1]), playerId: body.playerId },
          clock()
        );
        return sendJson(res, 200, result);
      }

      match = /^\/v1\/matches\/([^/]+)\/start$/.exec(pathname);
      if (method === "POST" && match) {
        const body = await readJsonBody(req);
        const updated = startMatch(
          store,
          { matchId: decodeURIComponent(match[1]), hostPlayerId: body.hostPlayerId },
          clock()
        );
        return sendJson(res, 200, { match: updated });
      }

      match = /^\/v1\/matches\/([^/]+)\/complete$/.exec(pathname);
      if (method === "POST" && match) {
        const body = await readJsonBody(req);
        const updated = completeMatch(
          store,
          { matchId: decodeURIComponent(match[1]), hostPlayerId: body.hostPlayerId },
          clock()
        );
        return sendJson(res, 200, { match: updated });
      }

      match = /^\/v1\/matches\/([^/]+)\/invites$/.exec(pathname);
      if (method === "POST" && match) {
        const body = await readJsonBody(req);
        const invite = createPartyInvite(
          store,
          {
            matchId: decodeURIComponent(match[1]),
            inviterId: body.inviterId,
            channelId: body.channelId,
            maxUses: body.maxUses,
            ttlSeconds: body.ttlSeconds,
            inviteSecret,
          },
          clock()
        );
        return sendJson(res, 201, { invite });
      }

      if (method === "POST" && pathname === "/v1/invites/accept") {
        const body = await readJsonBody(req);
        const result = acceptPartyInvite(
          store,
          { deepLink: body.deepLink, playerId: body.playerId, inviteSecret },
          clock()
        );
        return sendJson(res, 200, result);
      }

      match = /^\/v1\/invites\/([^/]+)\/revoke$/.exec(pathname);
      if (method === "POST" && match) {
        const body = await readJsonBody(req);
        const invite = revokePartyInvite(store, {
          inviteId: decodeURIComponent(match[1]),
          actorId: body.actorId,
        });
        return sendJson(res, 200, { invite });
      }

      // ---- Anti-Tamper Leaderboards ----
      match = /^\/v1\/leaderboards\/([^/]+)\/scores$/.exec(pathname);
      if (method === "POST" && match) {
        const body = await readJsonBody(req);
        const result = submitScore(
          store,
          { ...body, gameId: decodeURIComponent(match[1]) },
          attestationSecret,
          clock()
        );
        return sendJson(res, result.statusCode, result);
      }

      match = /^\/v1\/leaderboards\/([^/]+)\/audit$/.exec(pathname);
      if (method === "GET" && match) {
        const audit = listScoreAudit(store, decodeURIComponent(match[1]));
        return sendJson(res, 200, { audit });
      }

      match = /^\/v1\/leaderboards\/([^/]+)$/.exec(pathname);
      if (method === "GET" && match) {
        const limitParam = url.searchParams.get("limit");
        const limit = limitParam ? Number.parseInt(limitParam, 10) : 50;
        const board = getLeaderboard(store, { gameId: decodeURIComponent(match[1]), limit });
        return sendJson(res, 200, board);
      }

      // ---- Creator Marketplace & Idempotent QuantPay Entitlements ----
      if (method === "POST" && pathname === "/v1/marketplace/items") {
        const body = await readJsonBody(req);
        const item = createMarketplaceItem(store, body, clock());
        return sendJson(res, 201, { item });
      }

      if (method === "GET" && pathname === "/v1/marketplace/items") {
        const items = listMarketplaceItems(store, {
          gameId: url.searchParams.get("gameId") || undefined,
        });
        return sendJson(res, 200, { items });
      }

      if (method === "POST" && pathname === "/v1/marketplace/receipts") {
        const body = await readJsonBody(req);
        const signature = body.signature || req.headers["x-quantpay-signature"];
        const result = grantEntitlementFromReceipt(
          store,
          { receipt: body.receipt, signature, quantpayWebhookSecret },
          clock()
        );
        return sendJson(res, result.statusCode, {
          idempotentReplay: result.idempotentReplay,
          entitlement: result.entitlement,
        });
      }

      if (method === "GET" && pathname === "/v1/marketplace/entitlements") {
        const entitlements = listPlayerEntitlements(store, {
          playerId: url.searchParams.get("playerId"),
          gameId: url.searchParams.get("gameId") || undefined,
        });
        return sendJson(res, 200, { entitlements });
      }

      throw new HttpError(404, "NOT_FOUND", `Route '${method} ${pathname}' not found`);
    } catch (err) {
      if (err instanceof HttpError) {
        return sendJson(res, err.statusCode, {
          error: {
            code: err.code,
            message: err.message,
            details: err.details,
          },
        });
      }
      return sendJson(res, 500, {
        error: {
          code: "INTERNAL_ERROR",
          message: err instanceof Error ? err.message : "Unexpected server error",
        },
      });
    }
  });

  function close() {
    return new Promise((resolveClose, rejectClose) => {
      server.close((err) => {
        try {
          store.close();
        } catch {
          // Ignore double-close.
        }
        if (err && err.code !== "ERR_SERVER_NOT_RUNNING") {
          rejectClose(err);
        } else {
          resolveClose();
        }
      });
    });
  }

  return {
    server,
    store,
    secrets: { inviteSecret, attestationSecret, quantpayWebhookSecret },
    close,
  };
}
