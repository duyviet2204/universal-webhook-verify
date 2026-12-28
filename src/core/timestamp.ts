/** Default replay-protection tolerance window in seconds (5 minutes). */
export const DEFAULT_TOLERANCE_SECONDS = 300;

export type TimestampValidationResult =
  | { ok: true }
  | {
      ok: false;
      reason: "INVALID_HEADER_FORMAT" | "EXPIRED_TIMESTAMP" | "FUTURE_TIMESTAMP";
      message: string;
    };

const INTEGER_DIGITS_PATTERN = /^\d+$/;

/**
 * Strictly parses a non-negative Unix timestamp string (in seconds).
 * Returns `null` for empty strings, whitespace, decimals, signs, or unsafe integers.
 */
export function parseTimestamp(raw: string): number | null {
  if (!INTEGER_DIGITS_PATTERN.test(raw)) {
    return null;
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value)) {
    return null;
  }
  return value;
}

/**
 * Validates a Unix timestamp (in seconds) against a replay-attack tolerance window.
 *
 * - Default `toleranceSeconds` is `300`.
 * - Setting `toleranceSeconds` to `0` disables the age/future check (format validation still runs).
 * - Provide `nowSec` for deterministic tests instead of relying on wall-clock time.
 */
export function validateTimestamp(
  timestampSec: number,
  toleranceSeconds: number = DEFAULT_TOLERANCE_SECONDS,
  nowSec?: number,
): TimestampValidationResult {
  if (!Number.isFinite(timestampSec) || !Number.isInteger(timestampSec)) {
    return {
      ok: false,
      reason: "INVALID_HEADER_FORMAT",
      message: "Webhook timestamp must be a finite integer.",
    };
  }

  if (!Number.isFinite(toleranceSeconds) || toleranceSeconds < 0) {
    return {
      ok: false,
      reason: "INVALID_HEADER_FORMAT",
      message: "Timestamp tolerance must be a non-negative finite number.",
    };
  }

  if (toleranceSeconds === 0) {
    return { ok: true };
  }

  const now = nowSec ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(now)) {
    return {
      ok: false,
      reason: "INVALID_HEADER_FORMAT",
      message: "Current reference timestamp must be a finite number.",
    };
  }

  if (now - timestampSec > toleranceSeconds) {
    return {
      ok: false,
      reason: "EXPIRED_TIMESTAMP",
      message: `Webhook timestamp (${timestampSec}) is older than the allowed tolerance of ${toleranceSeconds}s.`,
    };
  }

  if (timestampSec - now > toleranceSeconds) {
    return {
      ok: false,
      reason: "FUTURE_TIMESTAMP",
      message: `Webhook timestamp (${timestampSec}) is further in the future than the allowed tolerance of ${toleranceSeconds}s.`,
    };
  }

  return { ok: true };
}
