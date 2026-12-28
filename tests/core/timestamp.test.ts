import { afterEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_TOLERANCE_SECONDS,
  parseTimestamp,
  validateTimestamp,
} from "../../src/core/timestamp.js";

describe("timestamp", () => {
  const NOW = 1_700_000_000;

  afterEach(() => {
    vi.useRealTimers();
  });

  describe("parseTimestamp", () => {
    it("parses valid non-negative integer Unix timestamps", () => {
      expect(parseTimestamp("0")).toBe(0);
      expect(parseTimestamp("1700000000")).toBe(1_700_000_000);
    });

    it("returns null for invalid timestamp strings", () => {
      const invalid = [
        "",
        " ",
        " 1700000000",
        "1700000000 ",
        "-1700000000",
        "+1700000000",
        "1700000000.5",
        "1e9",
        "0x10",
        "1700000000abc",
        "NaN",
        "Infinity",
        "999999999999999999999999",
      ];

      for (const raw of invalid) {
        expect(parseTimestamp(raw), `expected null for ${JSON.stringify(raw)}`).toBeNull();
      }
    });
  });

  describe("validateTimestamp", () => {
    it("uses a default tolerance of 300 seconds", () => {
      expect(DEFAULT_TOLERANCE_SECONDS).toBe(300);
      expect(validateTimestamp(NOW, undefined, NOW)).toEqual({ ok: true });
      expect(validateTimestamp(NOW - 300, undefined, NOW)).toEqual({
        ok: true,
      });
      expect(validateTimestamp(NOW + 300, undefined, NOW)).toEqual({
        ok: true,
      });
    });

    it("returns EXPIRED_TIMESTAMP when older than tolerance", () => {
      const result = validateTimestamp(NOW - 301, 300, NOW);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.reason).toBe("EXPIRED_TIMESTAMP");
      }
    });

    it("returns FUTURE_TIMESTAMP when further ahead than tolerance", () => {
      const result = validateTimestamp(NOW + 301, 300, NOW);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.reason).toBe("FUTURE_TIMESTAMP");
      }
    });

    it("enforces custom toleranceSeconds boundaries strictly", () => {
      expect(validateTimestamp(NOW - 60, 60, NOW)).toEqual({ ok: true });
      expect(validateTimestamp(NOW + 60, 60, NOW)).toEqual({ ok: true });

      const expired = validateTimestamp(NOW - 61, 60, NOW);
      expect(expired.ok).toBe(false);
      if (!expired.ok) {
        expect(expired.reason).toBe("EXPIRED_TIMESTAMP");
      }

      const future = validateTimestamp(NOW + 61, 60, NOW);
      expect(future.ok).toBe(false);
      if (!future.ok) {
        expect(future.reason).toBe("FUTURE_TIMESTAMP");
      }
    });

    it("skips age and future checks when toleranceSeconds is 0", () => {
      expect(validateTimestamp(0, 0, NOW)).toEqual({ ok: true });
      expect(validateTimestamp(NOW - 100_000, 0, NOW)).toEqual({ ok: true });
      expect(validateTimestamp(NOW + 100_000, 0, NOW)).toEqual({ ok: true });
    });

    it("rejects non-finite and non-integer timestamps even when toleranceSeconds is 0", () => {
      const invalidTimestamps = [NaN, Infinity, -Infinity, 1_700_000_000.5, -0.1];

      for (const ts of invalidTimestamps) {
        for (const tolerance of [300, 0]) {
          const result = validateTimestamp(ts, tolerance, NOW);
          expect(result.ok).toBe(false);
          if (!result.ok) {
            expect(result.reason).toBe("INVALID_HEADER_FORMAT");
          }
        }
      }
    });

    it("fails closed on invalid toleranceSeconds or nowSec", () => {
      for (const badTolerance of [-1, NaN, Infinity, -Infinity]) {
        const result = validateTimestamp(NOW, badTolerance, NOW);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.reason).toBe("INVALID_HEADER_FORMAT");
        }
      }

      for (const badNow of [NaN, Infinity, -Infinity]) {
        const result = validateTimestamp(NOW, 300, badNow);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.reason).toBe("INVALID_HEADER_FORMAT");
        }
      }
    });

    it("falls back to current system time when nowSec is omitted", () => {
      vi.useFakeTimers();
      vi.setSystemTime(NOW * 1000);

      expect(validateTimestamp(NOW - 100)).toEqual({ ok: true });

      const expired = validateTimestamp(NOW - 301);
      expect(expired.ok).toBe(false);
      if (!expired.ok) {
        expect(expired.reason).toBe("EXPIRED_TIMESTAMP");
      }
    });
  });
});
