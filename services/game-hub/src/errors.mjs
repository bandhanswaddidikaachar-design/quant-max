/**
 * Typed HTTP error envelope for QuantMax Game Hub.
 */
export class HttpError extends Error {
  constructor(statusCode, code, message, details = null) {
    super(message);
    this.name = "HttpError";
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

export function assertNonEmptyString(value, fieldName, maxLen = 256) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new HttpError(400, "INVALID_FIELD", `Field '${fieldName}' must be a non-empty string`);
  }
  const trimmed = value.trim();
  if (trimmed.length > maxLen) {
    throw new HttpError(400, "INVALID_FIELD", `Field '${fieldName}' exceeds max length ${maxLen}`);
  }
  return trimmed;
}

export function assertSafeInt(value, fieldName, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new HttpError(400, "INVALID_INTEGER", `Field '${fieldName}' must be a safe integer`);
  }
  if (value < min || value > max) {
    throw new HttpError(
      400,
      "OUT_OF_RANGE",
      `Field '${fieldName}' must be between ${min} and ${max}`,
      { field: fieldName, value, min, max }
    );
  }
  return value;
}
