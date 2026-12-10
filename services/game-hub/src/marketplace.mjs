/**
 * QuantMax Creator Marketplace & Idempotent QuantPay Purchase Receipt Entitlements.
 *
 * Enforces:
 *   - Strictly integer INR minor units (price_paise / amount_paise)
 *   - Signed QuantPay purchase receipts verified via timing-safe HMAC-SHA256
 *   - Strict idempotency on receipt_id: identical replays return the existing grant
 *     with zero duplicate rows; conflicting payloads for an existing receipt_id
 *     fail closed with 409 Conflict.
 */

import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { HttpError, assertNonEmptyString, assertSafeInt } from "./errors.mjs";
import { assertGameActive } from "./ugc.mjs";

const ALLOWED_ITEM_TYPES = new Set(["PASS", "COSMETIC", "DLC", "ACCESS"]);

function canonicalReceiptString(receipt) {
  return JSON.stringify({
    receiptId: receipt.receiptId,
    quantpayTxId: receipt.quantpayTxId,
    playerId: receipt.playerId,
    gameId: receipt.gameId,
    itemId: receipt.itemId,
    amountPaise: receipt.amountPaise,
    currency: receipt.currency,
    status: receipt.status,
  });
}

export function signQuantPayReceipt(receipt, webhookSecret) {
  return createHmac("sha256", webhookSecret).update(canonicalReceiptString(receipt)).digest("hex");
}

function hashReceipt(receipt) {
  return createHash("sha256").update(canonicalReceiptString(receipt)).digest("hex");
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function mapItemRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    gameId: row.game_id,
    creatorId: row.creator_id,
    sku: row.sku,
    title: row.title,
    itemType: row.item_type,
    pricePaise: row.price_paise,
    currency: row.currency,
    status: row.status,
    createdAt: row.created_at,
  };
}

function mapEntitlementRow(row) {
  if (!row) return null;
  return {
    seq: row.seq,
    id: row.id,
    receiptId: row.receipt_id,
    receiptHash: row.receipt_hash,
    quantpayTxId: row.quantpay_tx_id,
    playerId: row.player_id,
    gameId: row.game_id,
    itemId: row.item_id,
    amountPaise: row.amount_paise,
    currency: row.currency,
    status: row.status,
    grantedAt: row.granted_at,
  };
}

export function createMarketplaceItem(store, input, now = new Date()) {
  if (!input || typeof input !== "object") {
    throw new HttpError(400, "INVALID_BODY", "Marketplace item payload must be an object");
  }
  const gameId = assertNonEmptyString(input.gameId, "gameId", 64);
  const creatorId = assertNonEmptyString(input.creatorId, "creatorId", 120);
  const sku = assertNonEmptyString(input.sku, "sku", 64);
  const title = assertNonEmptyString(input.title, "title", 120);
  const itemType = assertNonEmptyString(input.itemType, "itemType", 32).toUpperCase();
  if (!ALLOWED_ITEM_TYPES.has(itemType)) {
    throw new HttpError(400, "INVALID_ITEM_TYPE", `itemType must be one of: ${[...ALLOWED_ITEM_TYPES].join(", ")}`);
  }
  const pricePaise = assertSafeInt(input.pricePaise, "pricePaise", { min: 0, max: 100_000_000 });
  const currency = assertNonEmptyString(input.currency || "INR", "currency", 8).toUpperCase();
  if (currency !== "INR") {
    throw new HttpError(400, "UNSUPPORTED_CURRENCY", "QuantMax marketplace supports INR integer paise only");
  }

  const nowIso = now.toISOString();
  const itemId = `itm_${randomUUID().replace(/-/g, "").slice(0, 16)}`;

  return store.transaction(() => {
    const game = assertGameActive(store, gameId);
    if (game.creatorId !== creatorId) {
      throw new HttpError(403, "CREATOR_MISMATCH", "Only the UGC game creator may publish marketplace items for it");
    }

    const duplicateSku = store.db
      .prepare("SELECT id FROM marketplace_items WHERE game_id = ? AND sku = ?")
      .get(gameId, sku);
    if (duplicateSku) {
      throw new HttpError(409, "SKU_EXISTS", `SKU '${sku}' already exists for game '${gameId}'`);
    }

    store.db
      .prepare(
        `INSERT INTO marketplace_items (
          id, game_id, creator_id, sku, title, item_type, price_paise, currency, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)`
      )
      .run(itemId, gameId, creatorId, sku, title, itemType, pricePaise, currency, nowIso);

    return mapItemRow(store.db.prepare("SELECT * FROM marketplace_items WHERE id = ?").get(itemId));
  });
}

export function listMarketplaceItems(store, { gameId } = {}) {
  const rows = gameId
    ? store.db.prepare("SELECT * FROM marketplace_items WHERE game_id = ? ORDER BY created_at DESC").all(gameId)
    : store.db.prepare("SELECT * FROM marketplace_items ORDER BY created_at DESC").all();
  return rows.map(mapItemRow);
}

export function grantEntitlementFromReceipt(store, { receipt, signature, quantpayWebhookSecret }, now = new Date()) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new HttpError(400, "INVALID_RECEIPT", "Field 'receipt' must be an object");
  }

  const normalized = {
    receiptId: assertNonEmptyString(receipt.receiptId, "receipt.receiptId", 128),
    quantpayTxId: assertNonEmptyString(receipt.quantpayTxId, "receipt.quantpayTxId", 128),
    playerId: assertNonEmptyString(receipt.playerId, "receipt.playerId", 120),
    gameId: assertNonEmptyString(receipt.gameId, "receipt.gameId", 64),
    itemId: assertNonEmptyString(receipt.itemId, "receipt.itemId", 64),
    amountPaise: assertSafeInt(receipt.amountPaise, "receipt.amountPaise", { min: 0, max: 100_000_000 }),
    currency: assertNonEmptyString(receipt.currency || "INR", "receipt.currency", 8).toUpperCase(),
    status: assertNonEmptyString(receipt.status, "receipt.status", 32).toUpperCase(),
  };

  const expectedSig = signQuantPayReceipt(normalized, quantpayWebhookSecret);
  if (!timingSafeHexEqual(signature, expectedSig)) {
    throw new HttpError(
      403,
      "INVALID_QUANTPAY_SIGNATURE",
      "QuantPay receipt HMAC-SHA256 signature verification failed; zero entitlements granted"
    );
  }

  if (normalized.currency !== "INR") {
    throw new HttpError(400, "UNSUPPORTED_CURRENCY", "QuantPay receipt currency must be INR");
  }
  if (normalized.status !== "PAID") {
    throw new HttpError(422, "RECEIPT_NOT_PAID", `QuantPay receipt status '${normalized.status}' is not PAID`);
  }

  const receiptHash = hashReceipt(normalized);
  const nowIso = now.toISOString();

  return store.transaction(() => {
    const existing = store.db
      .prepare("SELECT * FROM marketplace_entitlements WHERE receipt_id = ?")
      .get(normalized.receiptId);

    if (existing) {
      if (existing.receipt_hash !== receiptHash) {
        throw new HttpError(
          409,
          "RECEIPT_PAYLOAD_CONFLICT",
          `Receipt '${normalized.receiptId}' was already processed with a different payload`
        );
      }
      return {
        statusCode: 200,
        idempotentReplay: true,
        entitlement: mapEntitlementRow(existing),
      };
    }

    const existingTx = store.db
      .prepare("SELECT id, receipt_id FROM marketplace_entitlements WHERE quantpay_tx_id = ?")
      .get(normalized.quantpayTxId);
    if (existingTx) {
      throw new HttpError(
        409,
        "QUANTPAY_TX_ALREADY_CONSUMED",
        `QuantPay transaction '${normalized.quantpayTxId}' already granted under receipt '${existingTx.receipt_id}'`
      );
    }

    assertGameActive(store, normalized.gameId);

    const item = store.db
      .prepare("SELECT * FROM marketplace_items WHERE id = ? AND game_id = ?")
      .get(normalized.itemId, normalized.gameId);
    if (!item) {
      throw new HttpError(404, "ITEM_NOT_FOUND", `Marketplace item '${normalized.itemId}' not found for game`);
    }
    if (item.status !== "ACTIVE") {
      throw new HttpError(403, "ITEM_DISABLED", `Marketplace item '${normalized.itemId}' is disabled`);
    }
    if (normalized.amountPaise !== item.price_paise) {
      throw new HttpError(
        422,
        "RECEIPT_AMOUNT_MISMATCH",
        `Receipt amount ${normalized.amountPaise} paise does not match item price ${item.price_paise} paise`
      );
    }

    const entitlementId = `ent_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    store.db
      .prepare(
        `INSERT INTO marketplace_entitlements (
          id, receipt_id, receipt_hash, quantpay_tx_id, player_id,
          game_id, item_id, amount_paise, currency, status, granted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'GRANTED', ?)`
      )
      .run(
        entitlementId,
        normalized.receiptId,
        receiptHash,
        normalized.quantpayTxId,
        normalized.playerId,
        normalized.gameId,
        normalized.itemId,
        normalized.amountPaise,
        normalized.currency,
        nowIso
      );

    const inserted = store.db
      .prepare("SELECT * FROM marketplace_entitlements WHERE id = ?")
      .get(entitlementId);

    return {
      statusCode: 201,
      idempotentReplay: false,
      entitlement: mapEntitlementRow(inserted),
    };
  });
}

export function listPlayerEntitlements(store, { playerId, gameId } = {}) {
  const cleanPlayerId = assertNonEmptyString(playerId, "playerId", 120);
  const rows = gameId
    ? store.db
        .prepare("SELECT * FROM marketplace_entitlements WHERE player_id = ? AND game_id = ? ORDER BY seq ASC")
        .all(cleanPlayerId, gameId)
    : store.db
        .prepare("SELECT * FROM marketplace_entitlements WHERE player_id = ? ORDER BY seq ASC")
        .all(cleanPlayerId);
  return rows.map(mapEntitlementRow);
}
