import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createGameHubServer } from "../src/server.mjs";
import { canonicalManifestPayload } from "../src/sandbox.mjs";
import { signScoreAttestation } from "../src/leaderboard.mjs";
import { signQuantPayReceipt } from "../src/marketplace.mjs";

function makeTempDb(prefix = "quant-max-test-") {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  return {
    dir,
    dbPath: join(dir, "game-hub.sqlite"),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

async function startTestServer(options = {}) {
  const instance = createGameHubServer(options);
  await new Promise((resolve) => instance.server.listen(0, "127.0.0.1", resolve));
  const { port } = instance.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  async function request(method, path, body) {
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: body !== undefined ? { "content-type": "application/json" } : {},
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const json = await res.json();
    return { status: res.status, body: json };
  }

  return { ...instance, baseUrl, request };
}

function makeSignedUgcPayload(overrides = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundleDigest = createHash("sha256")
    .update(overrides._bundleBytes || "quantmax-godot4-pck-v1.0.0")
    .digest("hex");

  const manifest = {
    slug: overrides.slug || "sky-kart-arena",
    title: overrides.title || "Sky Kart Arena",
    creatorId: overrides.creatorId || "creator_alpha",
    engine: overrides.engine || "godot-4",
    version: overrides.version || "1.0.0",
    packageSha256: overrides.packageSha256 || bundleDigest,
    ageRating: overrides.ageRating || "E10+",
    permissions: overrides.permissions || [
      "multiplayer.match",
      "leaderboard.submit",
      "storage.kv",
      "https.allowlist",
    ],
    httpsAllowlist:
      overrides.httpsAllowlist !== undefined
        ? overrides.httpsAllowlist
        : ["https://cdn.quantrinity.in"],
    resourceBudget: overrides.resourceBudget || {
      maxMemoryMb: 256,
      maxFrameCpuMs: 12,
      maxDrawCalls: 1200,
      maxBundleMb: 48,
    },
    leaderboardBounds: overrides.leaderboardBounds || {
      maxScorePerMatch: 10000,
      minMatchDurationMs: 10000,
      maxScoreRatePerSec: 200,
    },
  };

  const payloadBuf = canonicalManifestPayload({
    ...manifest,
    permissions: [...manifest.permissions].map((p) => p.trim().toLowerCase()).sort(),
    httpsAllowlist: [...manifest.httpsAllowlist].map((u) => {
      try {
        return new URL(u).origin;
      } catch {
        return u;
      }
    }).sort(),
  });
  const signatureB64 =
    overrides.manifestSignatureB64 !== undefined
      ? overrides.manifestSignatureB64
      : sign(null, payloadBuf, privateKey).toString("base64");

  return {
    ...manifest,
    creatorPublicKeyPem: overrides.creatorPublicKeyPem ?? publicKeyPem,
    manifestSignatureB64: signatureB64,
    _privateKey: privateKey,
  };
}

describe("QuantMax Game Hub — QMX-01 Verification Suite", () => {
  test("1. WAL restart persistence survives server & database restart across all tables", async () => {
    const tmp = makeTempDb();
    try {
      const secrets = {
        inviteSecret: "test-invite-secret-wal",
        attestationSecret: "test-attestation-secret-wal",
        quantpayWebhookSecret: "test-quantpay-secret-wal",
      };

      // Boot 1: populate UGC game, match, QuantChat invite, leaderboard score, marketplace SKU & entitlement.
      const srv1 = await startTestServer({ dbPath: tmp.dbPath, ...secrets });
      const health1 = await srv1.request("GET", "/healthz");
      assert.equal(health1.status, 200);
      assert.equal(health1.body.journalMode, "wal");

      const ugcRes = await srv1.request("POST", "/v1/ugc/games", makeSignedUgcPayload({ slug: "wal-persist-race" }));
      assert.equal(ugcRes.status, 201);
      const gameId = ugcRes.body.game.id;

      const matchRes = await srv1.request("POST", "/v1/matches", {
        gameId,
        hostPlayerId: "player_host",
        backend: "nakama",
        region: "ap-south-1",
        mode: "time-trial",
        maxPlayers: 4,
      });
      assert.equal(matchRes.status, 201);
      const matchId = matchRes.body.match.id;

      const inviteRes = await srv1.request("POST", `/v1/matches/${matchId}/invites`, {
        inviterId: "player_host",
        channelId: "qchat_room_42",
        maxUses: 3,
        ttlSeconds: 3600,
      });
      assert.equal(inviteRes.status, 201);
      const deepLink = inviteRes.body.invite.deepLink;
      assert.ok(deepLink.startsWith(`quantchat://max/join/${matchId}?`));

      const acceptRes = await srv1.request("POST", "/v1/invites/accept", {
        deepLink,
        playerId: "player_guest",
      });
      assert.equal(acceptRes.status, 200);
      assert.equal(acceptRes.body.joined, true);

      const scoreNonce = "nonce_wal_001";
      const scoreDigest = signScoreAttestation(
        { gameId, matchId, playerId: "player_guest", score: 4200, durationMs: 30000, nonce: scoreNonce },
        secrets.attestationSecret
      );
      const scoreRes = await srv1.request("POST", `/v1/leaderboards/${gameId}/scores`, {
        matchId,
        playerId: "player_guest",
        score: 4200,
        durationMs: 30000,
        nonce: scoreNonce,
        attestationDigest: scoreDigest,
      });
      assert.equal(scoreRes.status, 201);
      assert.equal(scoreRes.body.accepted, true);

      const itemRes = await srv1.request("POST", "/v1/marketplace/items", {
        gameId,
        creatorId: "creator_alpha",
        sku: "season-pass-01",
        title: "Season 1 Kart Pass",
        itemType: "PASS",
        pricePaise: 29900,
        currency: "INR",
      });
      assert.equal(itemRes.status, 201);
      const itemId = itemRes.body.item.id;

      const receipt = {
        receiptId: "rcpt_wal_001",
        quantpayTxId: "qpay_tx_wal_001",
        playerId: "player_guest",
        gameId,
        itemId,
        amountPaise: 29900,
        currency: "INR",
        status: "PAID",
      };
      const receiptSig = signQuantPayReceipt(receipt, secrets.quantpayWebhookSecret);
      const entRes = await srv1.request("POST", "/v1/marketplace/receipts", {
        receipt,
        signature: receiptSig,
      });
      assert.equal(entRes.status, 201);
      const entitlementId = entRes.body.entitlement.id;

      // Shut down Boot 1 completely.
      await srv1.close();

      // Boot 2: reopen from the exact same WAL SQLite file and assert full durability.
      const srv2 = await startTestServer({ dbPath: tmp.dbPath, ...secrets });
      try {
        const health2 = await srv2.request("GET", "/healthz");
        assert.equal(health2.body.journalMode, "wal");

        const gameAfter = await srv2.request("GET", `/v1/ugc/games/${gameId}`);
        assert.equal(gameAfter.status, 200);
        assert.equal(gameAfter.body.game.slug, "wal-persist-race");

        const matchAfter = await srv2.request("GET", `/v1/matches/${matchId}`);
        assert.equal(matchAfter.status, 200);
        assert.equal(matchAfter.body.match.players.length, 2);

        const boardAfter = await srv2.request("GET", `/v1/leaderboards/${gameId}`);
        assert.equal(boardAfter.status, 200);
        assert.equal(boardAfter.body.entries.length, 1);
        assert.equal(boardAfter.body.entries[0].playerId, "player_guest");
        assert.equal(boardAfter.body.entries[0].bestScore, 4200);

        const entAfter = await srv2.request(
          "GET",
          `/v1/marketplace/entitlements?playerId=player_guest&gameId=${encodeURIComponent(gameId)}`
        );
        assert.equal(entAfter.status, 200);
        assert.equal(entAfter.body.entitlements.length, 1);
        assert.equal(entAfter.body.entitlements[0].id, entitlementId);
        assert.equal(entAfter.body.entitlements[0].amountPaise, 29900);
      } finally {
        await srv2.close();
      }
    } finally {
      tmp.cleanup();
    }
  });

  test("2. UGC manifest Ed25519 verification, permission sandbox escape denial & instant takedown kill-switch", async () => {
    const tmp = makeTempDb();
    const srv = await startTestServer({ dbPath: tmp.dbPath });
    try {
      // 2a. Reject raw filesystem escape
      const fsEscape = await srv.request(
        "POST",
        "/v1/ugc/games",
        makeSignedUgcPayload({ slug: "bad-fs-game", permissions: ["fs.read", "storage.kv"] })
      );
      assert.equal(fsEscape.status, 403);
      assert.equal(fsEscape.body.error.code, "SANDBOX_PERMISSION_DENIED");
      assert.equal(fsEscape.body.error.details.category, "RAW_FILESYSTEM_ESCAPE");

      // 2b. Reject raw network escape
      const netEscape = await srv.request(
        "POST",
        "/v1/ugc/games",
        makeSignedUgcPayload({ slug: "bad-net-game", permissions: ["net.raw"] })
      );
      assert.equal(netEscape.status, 403);
      assert.equal(netEscape.body.error.code, "SANDBOX_PERMISSION_DENIED");
      assert.equal(netEscape.body.error.details.category, "RAW_NETWORK_ESCAPE");

      // 2c. Reject native/FFI/shell escape
      const nativeEscape = await srv.request(
        "POST",
        "/v1/ugc/games",
        makeSignedUgcPayload({ slug: "bad-ffi-game", permissions: ["gdnative.load"] })
      );
      assert.equal(nativeEscape.status, 403);
      assert.equal(nativeEscape.body.error.details.category, "NATIVE_OR_EVAL_ESCAPE");

      // 2d. Reject non-HTTPS and SSRF metadata allowlist entries
      const httpEscape = await srv.request(
        "POST",
        "/v1/ugc/games",
        makeSignedUgcPayload({
          slug: "bad-http-game",
          permissions: ["https.allowlist"],
          httpsAllowlist: ["http://evil.example.com"],
        })
      );
      assert.equal(httpEscape.status, 403);
      assert.equal(httpEscape.body.error.code, "SANDBOX_NETWORK_ESCAPE");

      const ssrfEscape = await srv.request(
        "POST",
        "/v1/ugc/games",
        makeSignedUgcPayload({
          slug: "bad-ssrf-game",
          permissions: ["https.allowlist"],
          httpsAllowlist: ["https://169.254.169.254/latest/meta-data"],
        })
      );
      assert.equal(ssrfEscape.status, 403);
      assert.equal(ssrfEscape.body.error.code, "SANDBOX_SSRF_DENIED");

      // 2e. Reject over-budget memory & archived Minecraft- stub reference
      const overBudget = await srv.request(
        "POST",
        "/v1/ugc/games",
        makeSignedUgcPayload({
          slug: "over-budget-game",
          resourceBudget: { maxMemoryMb: 2048, maxFrameCpuMs: 12, maxDrawCalls: 500, maxBundleMb: 32 },
        })
      );
      assert.equal(overBudget.status, 400);
      assert.equal(overBudget.body.error.code, "OUT_OF_RANGE");

      const stubRef = await srv.request(
        "POST",
        "/v1/ugc/games",
        makeSignedUgcPayload({ slug: "voxel-minecraft-clone", title: "Minecraft Clone" })
      );
      assert.equal(stubRef.status, 403);
      assert.equal(stubRef.body.error.code, "ARCHIVED_STUB_FORBIDDEN");

      // 2f. Reject tampered package digest with invalid Ed25519 signature
      const validSigned = makeSignedUgcPayload({ slug: "tampered-digest-game" });
      validSigned.packageSha256 = "f".repeat(64);
      const badSigRes = await srv.request("POST", "/v1/ugc/games", validSigned);
      assert.equal(badSigRes.status, 403);
      assert.equal(badSigRes.body.error.code, "INVALID_ED25519_SIGNATURE");

      // 2g. Publish valid game, open match + invite + marketplace item, then pull instant takedown kill-switch
      const goodRes = await srv.request("POST", "/v1/ugc/games", makeSignedUgcPayload({ slug: "neon-drift-ok" }));
      assert.equal(goodRes.status, 201);
      const gameId = goodRes.body.game.id;

      const matchRes = await srv.request("POST", "/v1/matches", {
        gameId,
        hostPlayerId: "p1",
        backend: "colyseus",
      });
      assert.equal(matchRes.status, 201);
      const matchId = matchRes.body.match.id;

      const inviteRes = await srv.request("POST", `/v1/matches/${matchId}/invites`, {
        inviterId: "p1",
        channelId: "qchat_general",
      });
      assert.equal(inviteRes.status, 201);
      const deepLink = inviteRes.body.invite.deepLink;

      const itemRes = await srv.request("POST", "/v1/marketplace/items", {
        gameId,
        creatorId: "creator_alpha",
        sku: "neon-skin",
        title: "Neon Drift Skin",
        itemType: "COSMETIC",
        pricePaise: 9900,
      });
      assert.equal(itemRes.status, 201);

      const takedownRes = await srv.request("POST", `/v1/ugc/games/${gameId}/takedown`, {
        moderatorId: "mod_l2_safety",
        reason: "Detected covert asset policy breach",
      });
      assert.equal(takedownRes.status, 200);
      assert.equal(takedownRes.body.game.status, "TAKEN_DOWN");
      assert.equal(takedownRes.body.killSwitch.terminatedMatches, 1);
      assert.equal(takedownRes.body.killSwitch.revokedInvites, 1);
      assert.equal(takedownRes.body.killSwitch.disabledItems, 1);

      // Post-takedown: match is terminated, new matches fail, invite redemption fails, score fails.
      const matchCheck = await srv.request("GET", `/v1/matches/${matchId}`);
      assert.equal(matchCheck.body.match.status, "TERMINATED_BY_TAKEDOWN");

      const blockedMatch = await srv.request("POST", "/v1/matches", { gameId, hostPlayerId: "p2" });
      assert.equal(blockedMatch.status, 403);
      assert.equal(blockedMatch.body.error.code, "GAME_TAKEN_DOWN");

      const blockedInvite = await srv.request("POST", "/v1/invites/accept", { deepLink, playerId: "p2" });
      assert.equal(blockedInvite.status, 403);
      assert.equal(blockedInvite.body.error.code, "GAME_TAKEN_DOWN");

      const auditEvents = await srv.request("GET", `/v1/ugc/games/${gameId}/moderation-events`);
      assert.equal(auditEvents.body.events.length, 2);
      assert.deepEqual(
        auditEvents.body.events.map((e) => e.action),
        ["PUBLISH", "TAKEDOWN"]
      );

      // Verify append-only trigger blocks tampering with moderation events.
      assert.throws(() => {
        srv.store.db.prepare("DELETE FROM ugc_moderation_events WHERE game_id = ?").run(gameId);
      }, /append-only/);
    } finally {
      await srv.close();
      tmp.cleanup();
    }
  });

  test("3. QuantChat match invite lifecycle (signed deep-link, usage cap, tamper denial, revoke, expiry)", async () => {
    const tmp = makeTempDb();
    let currentTimeMs = Date.parse("2026-12-10T12:00:00.000Z");
    const srv = await startTestServer({
      dbPath: tmp.dbPath,
      now: () => new Date(currentTimeMs),
    });

    try {
      const gameRes = await srv.request("POST", "/v1/ugc/games", makeSignedUgcPayload({ slug: "party-brawl-ugc" }));
      assert.equal(gameRes.status, 201);
      const gameId = gameRes.body.game.id;

      const matchRes = await srv.request("POST", "/v1/matches", {
        gameId,
        hostPlayerId: "host_1",
        backend: "nakama",
        maxPlayers: 4,
      });
      assert.equal(matchRes.status, 201);
      const matchId = matchRes.body.match.id;

      // Issue invite with maxUses = 1
      const inv1Res = await srv.request("POST", `/v1/matches/${matchId}/invites`, {
        inviterId: "host_1",
        channelId: "qchat_squad_1",
        maxUses: 1,
        ttlSeconds: 300,
      });
      assert.equal(inv1Res.status, 201);
      const inv1 = inv1Res.body.invite;
      assert.ok(inv1.deepLink.startsWith(`quantchat://max/join/${matchId}?`));

      // Tampered deep-link signature must fail closed
      const tamperedLink = inv1.deepLink.replace(/sig=[0-9a-f]+/, `sig=${"0".repeat(64)}`);
      const tamperedRes = await srv.request("POST", "/v1/invites/accept", {
        deepLink: tamperedLink,
        playerId: "p_intruder",
      });
      assert.equal(tamperedRes.status, 403);
      assert.equal(tamperedRes.body.error.code, "INVALID_INVITE_SIGNATURE");

      // Valid player accepts -> joins match & exhausts 1-use invite
      const joinRes = await srv.request("POST", "/v1/invites/accept", {
        deepLink: inv1.deepLink,
        playerId: "p_friend_1",
      });
      assert.equal(joinRes.status, 200);
      assert.equal(joinRes.body.joined, true);
      assert.equal(joinRes.body.invite.status, "EXHAUSTED");
      assert.equal(joinRes.body.match.players.length, 2);

      // Second player using exhausted invite fails with 410
      const exhaustedRes = await srv.request("POST", "/v1/invites/accept", {
        deepLink: inv1.deepLink,
        playerId: "p_friend_2",
      });
      assert.equal(exhaustedRes.status, 410);
      assert.equal(exhaustedRes.body.error.code, "INVITE_EXHAUSTED");

      // Revoked invite fails with 410
      const inv2Res = await srv.request("POST", `/v1/matches/${matchId}/invites`, {
        inviterId: "host_1",
        channelId: "qchat_squad_1",
        maxUses: 2,
        ttlSeconds: 300,
      });
      assert.equal(inv2Res.status, 201);
      const revRes = await srv.request("POST", `/v1/invites/${inv2Res.body.invite.id}/revoke`, {
        actorId: "host_1",
      });
      assert.equal(revRes.status, 200);
      assert.equal(revRes.body.invite.status, "REVOKED");

      const afterRevoke = await srv.request("POST", "/v1/invites/accept", {
        deepLink: inv2Res.body.invite.deepLink,
        playerId: "p_friend_2",
      });
      assert.equal(afterRevoke.status, 410);
      assert.equal(afterRevoke.body.error.code, "INVITE_REVOKED");

      // Expired invite fails with 410 after TTL elapses
      const inv3Res = await srv.request("POST", `/v1/matches/${matchId}/invites`, {
        inviterId: "host_1",
        channelId: "qchat_squad_1",
        maxUses: 2,
        ttlSeconds: 60,
      });
      assert.equal(inv3Res.status, 201);

      currentTimeMs += 61_000;
      const expiredRes = await srv.request("POST", "/v1/invites/accept", {
        deepLink: inv3Res.body.invite.deepLink,
        playerId: "p_friend_2",
      });
      assert.equal(expiredRes.status, 410);
      assert.equal(expiredRes.body.error.code, "INVITE_EXPIRED");
    } finally {
      await srv.close();
      tmp.cleanup();
    }
  });

  test("4. Leaderboard anti-tamper bounds (attestation, membership, ceiling, duration, velocity, replay)", async () => {
    const tmp = makeTempDb();
    const srv = await startTestServer({ dbPath: tmp.dbPath });
    try {
      const gameRes = await srv.request(
        "POST",
        "/v1/ugc/games",
        makeSignedUgcPayload({
          slug: "anti-tamper-arena",
          leaderboardBounds: {
            maxScorePerMatch: 5000,
            minMatchDurationMs: 10000,
            maxScoreRatePerSec: 100, // max 100 pts/sec => max 1000 pts in 10s, 3000 pts in 30s
          },
        })
      );
      assert.equal(gameRes.status, 201);
      const gameId = gameRes.body.game.id;

      const matchRes = await srv.request("POST", "/v1/matches", {
        gameId,
        hostPlayerId: "player_legit",
        maxPlayers: 4,
      });
      const matchId = matchRes.body.match.id;
      await srv.request("POST", `/v1/matches/${matchId}/join`, { playerId: "player_cheater" });
      await srv.request("POST", `/v1/matches/${matchId}/start`, { hostPlayerId: "player_legit" });

      const attest = (payload) => signScoreAttestation({ gameId, matchId, ...payload }, srv.secrets.attestationSecret);

      // 4a. Legitimate score accepted (2500 pts over 30s = 83.3 pts/s <= 100 pts/s)
      const legit = { playerId: "player_legit", score: 2500, durationMs: 30000, nonce: "n_legit_1" };
      const rLegit = await srv.request("POST", `/v1/leaderboards/${gameId}/scores`, {
        matchId,
        ...legit,
        attestationDigest: attest(legit),
      });
      assert.equal(rLegit.status, 201);
      assert.equal(rLegit.body.verdict, "ACCEPTED");

      // 4b. Replay of exact same nonce rejected (409)
      const rReplay = await srv.request("POST", `/v1/leaderboards/${gameId}/scores`, {
        matchId,
        ...legit,
        attestationDigest: attest(legit),
      });
      assert.equal(rReplay.status, 409);
      assert.equal(rReplay.body.verdict, "REJECTED_REPLAY");

      // 4c. Non-participant rejected (403)
      const outsider = { playerId: "player_outsider", score: 1000, durationMs: 20000, nonce: "n_outsider" };
      const rOutsider = await srv.request("POST", `/v1/leaderboards/${gameId}/scores`, {
        matchId,
        ...outsider,
        attestationDigest: attest(outsider),
      });
      assert.equal(rOutsider.status, 403);
      assert.equal(rOutsider.body.verdict, "REJECTED_NOT_PARTICIPANT");

      // 4d. Forged attestation rejected (403)
      const rForged = await srv.request("POST", `/v1/leaderboards/${gameId}/scores`, {
        matchId,
        playerId: "player_cheater",
        score: 2000,
        durationMs: 30000,
        nonce: "n_forged",
        attestationDigest: "a".repeat(64),
      });
      assert.equal(rForged.status, 403);
      assert.equal(rForged.body.verdict, "REJECTED_INVALID_ATTESTATION");

      // 4e. Score exceeding maxScorePerMatch rejected (422)
      const tooHigh = { playerId: "player_cheater", score: 5001, durationMs: 120000, nonce: "n_cap" };
      const rCap = await srv.request("POST", `/v1/leaderboards/${gameId}/scores`, {
        matchId,
        ...tooHigh,
        attestationDigest: attest(tooHigh),
      });
      assert.equal(rCap.status, 422);
      assert.equal(rCap.body.verdict, "REJECTED_EXCEEDS_MAX_SCORE");

      // 4f. Duration below minMatchDurationMs rejected (422)
      const tooShort = { playerId: "player_cheater", score: 100, durationMs: 4000, nonce: "n_short" };
      const rShort = await srv.request("POST", `/v1/leaderboards/${gameId}/scores`, {
        matchId,
        ...tooShort,
        attestationDigest: attest(tooShort),
      });
      assert.equal(rShort.status, 422);
      assert.equal(rShort.body.verdict, "REJECTED_DURATION_TOO_SHORT");

      // 4g. Velocity exceeding maxScoreRatePerSec rejected (422: 2000 pts in 10s = 200 pts/s > 100 pts/s)
      const tooFast = { playerId: "player_cheater", score: 2000, durationMs: 10000, nonce: "n_fast" };
      const rFast = await srv.request("POST", `/v1/leaderboards/${gameId}/scores`, {
        matchId,
        ...tooFast,
        attestationDigest: attest(tooFast),
      });
      assert.equal(rFast.status, 422);
      assert.equal(rFast.body.verdict, "REJECTED_VELOCITY_EXCEEDED");

      // 4h. Non-integer score rejected (400)
      const rFloat = await srv.request("POST", `/v1/leaderboards/${gameId}/scores`, {
        matchId,
        playerId: "player_cheater",
        score: 123.45,
        durationMs: 20000,
        nonce: "n_float",
        attestationDigest: "b".repeat(64),
      });
      assert.equal(rFloat.status, 400);
      assert.equal(rFloat.body.error.code, "REJECTED_NEGATIVE_OR_NON_INTEGER");

      // 4i. Ranked leaderboard contains ONLY the legitimate accepted entry
      const board = await srv.request("GET", `/v1/leaderboards/${gameId}`);
      assert.equal(board.status, 200);
      assert.equal(board.body.entries.length, 1);
      assert.equal(board.body.entries[0].playerId, "player_legit");
      assert.equal(board.body.entries[0].bestScore, 2500);

      // 4j. Audit log preserved all 6 persisted attempts (1 accepted + 5 tamper rejections) & is immutable
      const audit = await srv.request("GET", `/v1/leaderboards/${gameId}/audit`);
      assert.equal(audit.body.audit.length, 6);
      assert.throws(() => {
        srv.store.db.prepare("UPDATE leaderboard_scores SET verdict = 'ACCEPTED' WHERE game_id = ?").run(gameId);
      }, /append-only/);
    } finally {
      await srv.close();
      tmp.cleanup();
    }
  });

  test("5. Idempotent QuantPay marketplace entitlements (zero duplicate grants, forged signature & conflict denial)", async () => {
    const tmp = makeTempDb();
    const srv = await startTestServer({ dbPath: tmp.dbPath });
    try {
      const gameRes = await srv.request("POST", "/v1/ugc/games", makeSignedUgcPayload({ slug: "creator-market-ugc" }));
      assert.equal(gameRes.status, 201);
      const gameId = gameRes.body.game.id;

      const itemRes = await srv.request("POST", "/v1/marketplace/items", {
        gameId,
        creatorId: "creator_alpha",
        sku: "expansion-pack-1",
        title: "Galactic Expansion Pack",
        itemType: "DLC",
        pricePaise: 49900,
        currency: "INR",
      });
      assert.equal(itemRes.status, 201);
      const itemId = itemRes.body.item.id;

      const receipt = {
        receiptId: "rcpt_qpay_99001",
        quantpayTxId: "qpay_tx_99001",
        playerId: "buyer_01",
        gameId,
        itemId,
        amountPaise: 49900,
        currency: "INR",
        status: "PAID",
      };
      const validSig = signQuantPayReceipt(receipt, srv.secrets.quantpayWebhookSecret);

      // 5a. Forged signature grants nothing
      const forgedRes = await srv.request("POST", "/v1/marketplace/receipts", {
        receipt,
        signature: "deadbeef".repeat(8),
      });
      assert.equal(forgedRes.status, 403);
      assert.equal(forgedRes.body.error.code, "INVALID_QUANTPAY_SIGNATURE");

      const emptyBefore = await srv.request("GET", `/v1/marketplace/entitlements?playerId=buyer_01`);
      assert.equal(emptyBefore.body.entitlements.length, 0);

      // 5b. Amount mismatch fails closed
      const underpaid = { ...receipt, receiptId: "rcpt_underpaid", quantpayTxId: "qpay_underpaid", amountPaise: 100 };
      const underpaidRes = await srv.request("POST", "/v1/marketplace/receipts", {
        receipt: underpaid,
        signature: signQuantPayReceipt(underpaid, srv.secrets.quantpayWebhookSecret),
      });
      assert.equal(underpaidRes.status, 422);
      assert.equal(underpaidRes.body.error.code, "RECEIPT_AMOUNT_MISMATCH");

      // 5c. First valid receipt grants entitlement (201)
      const grant1 = await srv.request("POST", "/v1/marketplace/receipts", {
        receipt,
        signature: validSig,
      });
      assert.equal(grant1.status, 201);
      assert.equal(grant1.body.idempotentReplay, false);
      const entitlementId = grant1.body.entitlement.id;

      // 5d. Exact duplicate receipt replay returns 200 idempotentReplay: true with ZERO duplicate grants
      const grant2 = await srv.request("POST", "/v1/marketplace/receipts", {
        receipt,
        signature: validSig,
      });
      assert.equal(grant2.status, 200);
      assert.equal(grant2.body.idempotentReplay, true);
      assert.equal(grant2.body.entitlement.id, entitlementId);

      // 5e. Reusing same receiptId with mutated payload fails closed (409)
      const mutated = { ...receipt, playerId: "buyer_hijack" };
      const conflictRes = await srv.request("POST", "/v1/marketplace/receipts", {
        receipt: mutated,
        signature: signQuantPayReceipt(mutated, srv.secrets.quantpayWebhookSecret),
      });
      assert.equal(conflictRes.status, 409);
      assert.equal(conflictRes.body.error.code, "RECEIPT_PAYLOAD_CONFLICT");

      // 5f. Reusing same quantpayTxId under a different receiptId fails closed (409)
      const reusedTx = { ...receipt, receiptId: "rcpt_qpay_99002" };
      const reusedTxRes = await srv.request("POST", "/v1/marketplace/receipts", {
        receipt: reusedTx,
        signature: signQuantPayReceipt(reusedTx, srv.secrets.quantpayWebhookSecret),
      });
      assert.equal(reusedTxRes.status, 409);
      assert.equal(reusedTxRes.body.error.code, "QUANTPAY_TX_ALREADY_CONSUMED");

      // 5g. Confirm exactly 1 entitlement row exists for buyer_01
      const entList = await srv.request("GET", `/v1/marketplace/entitlements?playerId=buyer_01`);
      assert.equal(entList.status, 200);
      assert.equal(entList.body.entitlements.length, 1);
      assert.equal(entList.body.entitlements[0].id, entitlementId);
      assert.equal(entList.body.entitlements[0].receiptId, "rcpt_qpay_99001");
    } finally {
      await srv.close();
      tmp.cleanup();
    }
  });
});
