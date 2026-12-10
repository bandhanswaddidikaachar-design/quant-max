/**
 * QuantMax UGC Sandbox Policy & Ed25519 Manifest Digest Verifier.
 *
 * Enforces:
 *   - Deterministic Ed25519 signature over canonical manifest + SHA-256 package digest
 *   - Valid age rating (E, E10+, T, M)
 *   - Strict capability allowlist denying raw filesystem, raw/unrestricted network,
 *     shell/process/native/FFI/eval escapes, and unknown permissions (fail-closed)
 *   - HTTPS-only declared egress allowlist blocking loopback, RFC1918, and cloud metadata IPs
 *   - Resource budget ceilings (CPU/frame, memory, draw calls, bundle size)
 *   - Archived Minecraft- stub exclusion (zero imports, namespaces, or .jar/.class/.glsl blobs)
 */

import { createPublicKey, verify } from "node:crypto";
import { HttpError, assertNonEmptyString, assertSafeInt } from "./errors.mjs";

export const ALLOWED_ENGINES = new Set(["godot-4"]);
export const ALLOWED_AGE_RATINGS = new Set(["E", "E10+", "T", "M"]);

export const ALLOWED_SANDBOX_PERMISSIONS = new Set([
  "storage.kv",
  "multiplayer.match",
  "leaderboard.submit",
  "audio.playback",
  "input.gamepad",
  "ui.hud",
  "https.allowlist",
]);

const EXPLICIT_ESCAPE_PATTERNS = [
  { pattern: /^(fs|file|filesystem|disk|os\.fs)\b/i, category: "RAW_FILESYSTEM_ESCAPE" },
  { pattern: /^(net|network|socket|tcp|udp|dns|raw_net)\b/i, category: "RAW_NETWORK_ESCAPE" },
  { pattern: /^(shell|exec|process|spawn|cmd|syscall)\b/i, category: "PROCESS_EXEC_ESCAPE" },
  { pattern: /^(native|ffi|gdnative|gdextension|wasm\.unsafe|eval|dynamic_code)\b/i, category: "NATIVE_OR_EVAL_ESCAPE" },
];

const BLOCKED_STUB_PATTERN = /\b(minecraft|mojang)\b|\.(jar|class|glsl)\b/i;

export const RESOURCE_BUDGET_LIMITS = Object.freeze({
  maxMemoryMb: 512,
  maxFrameCpuMs: 16,
  maxDrawCalls: 2000,
  maxBundleMb: 128,
});

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SLUG_RE = /^[a-z0-9][a-z0-9-]{2,63}$/;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

function isPrivateOrMetadataHost(hostname) {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower === "0.0.0.0" ||
    lower === "::1" ||
    lower === "metadata.google.internal"
  ) {
    return true;
  }
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

export function validatePermissions(permissions, httpsAllowlist = []) {
  if (!Array.isArray(permissions)) {
    throw new HttpError(400, "INVALID_PERMISSIONS", "Field 'permissions' must be an array");
  }
  if (!Array.isArray(httpsAllowlist)) {
    throw new HttpError(400, "INVALID_HTTPS_ALLOWLIST", "Field 'httpsAllowlist' must be an array");
  }

  const normalizedPerms = [];
  const seen = new Set();

  for (const rawPerm of permissions) {
    if (typeof rawPerm !== "string" || rawPerm.trim().length === 0) {
      throw new HttpError(400, "INVALID_PERMISSIONS", "Every permission must be a non-empty string");
    }
    const perm = rawPerm.trim().toLowerCase();

    for (const rule of EXPLICIT_ESCAPE_PATTERNS) {
      if (rule.pattern.test(perm)) {
        throw new HttpError(
          403,
          "SANDBOX_PERMISSION_DENIED",
          `Permission '${perm}' denied by QuantMax sandbox (${rule.category})`,
          { permission: perm, category: rule.category }
        );
      }
    }

    if (!ALLOWED_SANDBOX_PERMISSIONS.has(perm)) {
      throw new HttpError(
        403,
        "SANDBOX_PERMISSION_DENIED",
        `Unknown or disallowed permission '${perm}' rejected (fail-closed sandbox)`,
        { permission: perm, category: "UNKNOWN_CAPABILITY" }
      );
    }

    if (!seen.has(perm)) {
      seen.add(perm);
      normalizedPerms.push(perm);
    }
  }

  normalizedPerms.sort();

  const normalizedHosts = [];
  if (httpsAllowlist.length > 0 && !seen.has("https.allowlist")) {
    throw new HttpError(
      403,
      "SANDBOX_NETWORK_UNDECLARED",
      "httpsAllowlist entries require explicit 'https.allowlist' capability"
    );
  }
  if (httpsAllowlist.length > 10) {
    throw new HttpError(403, "SANDBOX_NETWORK_LIMIT", "httpsAllowlist cannot exceed 10 origins");
  }

  const seenUrls = new Set();
  for (const rawUrl of httpsAllowlist) {
    if (typeof rawUrl !== "string") {
      throw new HttpError(400, "INVALID_HTTPS_ALLOWLIST", "Every httpsAllowlist entry must be a string URL");
    }
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new HttpError(400, "INVALID_HTTPS_ALLOWLIST", `Malformed allowlist URL '${rawUrl}'`);
    }
    if (parsed.protocol !== "https:") {
      throw new HttpError(
        403,
        "SANDBOX_NETWORK_ESCAPE",
        `Non-HTTPS egress '${rawUrl}' denied by QuantMax sandbox`
      );
    }
    if (isPrivateOrMetadataHost(parsed.hostname)) {
      throw new HttpError(
        403,
        "SANDBOX_SSRF_DENIED",
        `Private, loopback, or metadata host '${parsed.hostname}' denied by QuantMax sandbox`
      );
    }
    const origin = parsed.origin;
    if (!seenUrls.has(origin)) {
      seenUrls.add(origin);
      normalizedHosts.push(origin);
    }
  }
  normalizedHosts.sort();

  return { permissions: normalizedPerms, httpsAllowlist: normalizedHosts };
}

export function validateResourceBudget(budget) {
  if (!budget || typeof budget !== "object" || Array.isArray(budget)) {
    throw new HttpError(400, "INVALID_RESOURCE_BUDGET", "Field 'resourceBudget' must be an object");
  }
  const normalized = {
    maxMemoryMb: assertSafeInt(budget.maxMemoryMb, "resourceBudget.maxMemoryMb", {
      min: 16,
      max: RESOURCE_BUDGET_LIMITS.maxMemoryMb,
    }),
    maxFrameCpuMs: assertSafeInt(budget.maxFrameCpuMs, "resourceBudget.maxFrameCpuMs", {
      min: 1,
      max: RESOURCE_BUDGET_LIMITS.maxFrameCpuMs,
    }),
    maxDrawCalls: assertSafeInt(budget.maxDrawCalls, "resourceBudget.maxDrawCalls", {
      min: 10,
      max: RESOURCE_BUDGET_LIMITS.maxDrawCalls,
    }),
    maxBundleMb: assertSafeInt(budget.maxBundleMb, "resourceBudget.maxBundleMb", {
      min: 1,
      max: RESOURCE_BUDGET_LIMITS.maxBundleMb,
    }),
  };
  return normalized;
}

/**
 * Deterministic canonical JSON payload signed with the creator's Ed25519 private key.
 * Keys are serialized in a fixed canonical order so verification is reproducible across runtimes.
 */
export function canonicalManifestPayload(manifest) {
  const canonical = {
    slug: manifest.slug,
    title: manifest.title,
    creatorId: manifest.creatorId,
    engine: manifest.engine,
    version: manifest.version,
    packageSha256: manifest.packageSha256,
    ageRating: manifest.ageRating,
    permissions: [...manifest.permissions].sort(),
    httpsAllowlist: [...manifest.httpsAllowlist].sort(),
    resourceBudget: {
      maxBundleMb: manifest.resourceBudget.maxBundleMb,
      maxDrawCalls: manifest.resourceBudget.maxDrawCalls,
      maxFrameCpuMs: manifest.resourceBudget.maxFrameCpuMs,
      maxMemoryMb: manifest.resourceBudget.maxMemoryMb,
    },
    leaderboardBounds: {
      maxScorePerMatch: manifest.leaderboardBounds.maxScorePerMatch,
      maxScoreRatePerSec: manifest.leaderboardBounds.maxScoreRatePerSec,
      minMatchDurationMs: manifest.leaderboardBounds.minMatchDurationMs,
    },
  };
  return Buffer.from(JSON.stringify(canonical), "utf8");
}

export function verifyEd25519Manifest(manifest, publicKeyPem, signatureB64) {
  if (typeof publicKeyPem !== "string" || !publicKeyPem.includes("BEGIN PUBLIC KEY")) {
    throw new HttpError(400, "INVALID_PUBLIC_KEY", "creatorPublicKeyPem must be an Ed25519 SPKI PEM public key");
  }
  if (typeof signatureB64 !== "string" || signatureB64.trim().length === 0) {
    throw new HttpError(400, "MISSING_SIGNATURE", "manifestSignatureB64 is required");
  }

  let keyObj;
  try {
    keyObj = createPublicKey(publicKeyPem);
  } catch {
    throw new HttpError(400, "INVALID_PUBLIC_KEY", "Unable to parse creatorPublicKeyPem");
  }

  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new HttpError(
      400,
      "UNSUPPORTED_KEY_TYPE",
      `Creator key must be Ed25519; received '${keyObj.asymmetricKeyType}'`
    );
  }

  let sigBuf;
  try {
    sigBuf = Buffer.from(signatureB64, "base64");
  } catch {
    throw new HttpError(400, "INVALID_SIGNATURE_ENCODING", "manifestSignatureB64 must be valid base64");
  }

  if (sigBuf.length !== 64) {
    throw new HttpError(403, "INVALID_ED25519_SIGNATURE", "Ed25519 signature must be exactly 64 bytes");
  }

  const payload = canonicalManifestPayload(manifest);
  const ok = verify(null, payload, keyObj, sigBuf);
  if (!ok) {
    throw new HttpError(
      403,
      "INVALID_ED25519_SIGNATURE",
      "Ed25519 manifest & package digest signature verification failed"
    );
  }
  return true;
}

export function validateAndVerifyUgcSubmission(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new HttpError(400, "INVALID_BODY", "UGC manifest payload must be a JSON object");
  }

  const slug = assertNonEmptyString(input.slug, "slug", 64).toLowerCase();
  if (!SLUG_RE.test(slug)) {
    throw new HttpError(400, "INVALID_SLUG", "Slug must be 3-64 lowercase alphanumeric or hyphen chars");
  }

  const title = assertNonEmptyString(input.title, "title", 120);
  const creatorId = assertNonEmptyString(input.creatorId, "creatorId", 120);
  const engine = assertNonEmptyString(input.engine || "godot-4", "engine", 32).toLowerCase();
  if (!ALLOWED_ENGINES.has(engine)) {
    throw new HttpError(400, "UNSUPPORTED_ENGINE", `Engine '${engine}' is not permitted; allowed: godot-4`);
  }

  const version = assertNonEmptyString(input.version, "version", 32);
  if (!SEMVER_RE.test(version)) {
    throw new HttpError(400, "INVALID_VERSION", "Version must follow semantic versioning (e.g. 1.0.0)");
  }

  const packageSha256 = assertNonEmptyString(input.packageSha256, "packageSha256", 64).toLowerCase();
  if (!SHA256_HEX_RE.test(packageSha256)) {
    throw new HttpError(400, "INVALID_PACKAGE_DIGEST", "packageSha256 must be a 64-char lowercase hex SHA-256 digest");
  }

  const ageRating = assertNonEmptyString(input.ageRating, "ageRating", 8);
  if (!ALLOWED_AGE_RATINGS.has(ageRating)) {
    throw new HttpError(400, "INVALID_AGE_RATING", `ageRating must be one of: ${[...ALLOWED_AGE_RATINGS].join(", ")}`);
  }

  // Enforce N10: archived Minecraft- stub exclusion at manifest boundary.
  const combinedText = `${slug} ${title} ${JSON.stringify(input.permissions ?? [])} ${JSON.stringify(input.httpsAllowlist ?? [])}`;
  if (BLOCKED_STUB_PATTERN.test(combinedText)) {
    throw new HttpError(
      403,
      "ARCHIVED_STUB_FORBIDDEN",
      "Manifest references forbidden archived Minecraft- stub assets or namespace"
    );
  }

  const { permissions, httpsAllowlist } = validatePermissions(input.permissions, input.httpsAllowlist ?? []);
  const resourceBudget = validateResourceBudget(input.resourceBudget);

  const boundsIn = input.leaderboardBounds ?? {};
  const leaderboardBounds = {
    maxScorePerMatch: assertSafeInt(boundsIn.maxScorePerMatch ?? 100000, "leaderboardBounds.maxScorePerMatch", {
      min: 1,
      max: 1_000_000_000,
    }),
    minMatchDurationMs: assertSafeInt(
      boundsIn.minMatchDurationMs ?? 5000,
      "leaderboardBounds.minMatchDurationMs",
      { min: 1000, max: 3_600_000 }
    ),
    maxScoreRatePerSec: assertSafeInt(
      boundsIn.maxScoreRatePerSec ?? 1000,
      "leaderboardBounds.maxScoreRatePerSec",
      { min: 1, max: 10_000_000 }
    ),
  };

  const normalizedManifest = {
    slug,
    title,
    creatorId,
    engine,
    version,
    packageSha256,
    ageRating,
    permissions,
    httpsAllowlist,
    resourceBudget,
    leaderboardBounds,
  };

  verifyEd25519Manifest(normalizedManifest, input.creatorPublicKeyPem, input.manifestSignatureB64);

  return {
    manifest: normalizedManifest,
    creatorPublicKeyPem: input.creatorPublicKeyPem,
    manifestSignatureB64: input.manifestSignatureB64,
  };
}
