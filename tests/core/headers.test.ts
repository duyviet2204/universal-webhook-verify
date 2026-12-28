import { describe, expect, it } from "vitest";
import { getHeader } from "../../src/core/headers.js";

describe("getHeader", () => {
  describe("with Fetch Headers instance", () => {
    it("reads headers case-insensitively", () => {
      const headers = new Headers({
        "X-Hub-Signature-256": "sha256=abcdef",
        "Stripe-Signature": "t=123,v1=xyz",
      });

      expect(getHeader(headers, "x-hub-signature-256")).toBe("sha256=abcdef");
      expect(getHeader(headers, "X-HUB-SIGNATURE-256")).toBe("sha256=abcdef");
      expect(getHeader(headers, "X-Hub-Signature-256")).toBe("sha256=abcdef");
      expect(getHeader(headers, "stripe-signature")).toBe("t=123,v1=xyz");
    });

    it("returns undefined for missing or invalid header names", () => {
      const headers = new Headers({ "x-test": "value" });

      expect(getHeader(headers, "x-missing")).toBeUndefined();
      expect(getHeader(headers, "")).toBeUndefined();
      expect(getHeader(headers, "invalid header name")).toBeUndefined();
    });

    it("preserves empty string header values", () => {
      const headers = new Headers({ "x-empty": "" });
      expect(getHeader(headers, "X-Empty")).toBe("");
    });

    it("supports duck-typed Headers-like objects (e.g. cross-realm)", () => {
      const map = new Map([["x-signature", "sig-123"]]);
      const headersLike = {
        get(name: string) {
          return map.get(name.toLowerCase()) ?? null;
        },
        has(name: string) {
          return map.has(name.toLowerCase());
        },
      } as unknown as Headers;

      expect(getHeader(headersLike, "X-Signature")).toBe("sig-123");
      expect(getHeader(headersLike, "X-Missing")).toBeUndefined();
    });
  });

  describe("with plain header objects", () => {
    it("reads headers case-insensitively", () => {
      const headers: Record<string, string | string[] | undefined> = {
        "Stripe-Signature": "t=1700000000,v1=abc",
        "x-shopify-hmac-sha256": "base64sig==",
        "X-SLACK-REQUEST-TIMESTAMP": "1700000000",
      };

      expect(getHeader(headers, "stripe-signature")).toBe(
        "t=1700000000,v1=abc",
      );
      expect(getHeader(headers, "STRIPE-SIGNATURE")).toBe(
        "t=1700000000,v1=abc",
      );
      expect(getHeader(headers, "X-Shopify-Hmac-Sha256")).toBe("base64sig==");
      expect(getHeader(headers, "x-slack-request-timestamp")).toBe(
        "1700000000",
      );
    });

    it("returns the first element when a header value is a string array", () => {
      const headers = {
        "X-Signature": ["first-sig", "second-sig"],
        "X-Empty-Array": [] as string[],
      };

      expect(getHeader(headers, "x-signature")).toBe("first-sig");
      expect(getHeader(headers, "x-empty-array")).toBeUndefined();
    });

    it("skips undefined entries and falls through to defined case variants", () => {
      const headers: Record<string, string | string[] | undefined> = {
        "x-sig": undefined,
        "X-Sig": "real-sig",
        "x-only-undefined": undefined,
      };

      expect(getHeader(headers, "x-sig")).toBe("real-sig");
      expect(getHeader(headers, "x-only-undefined")).toBeUndefined();
    });

    it("preserves empty string values", () => {
      const headers = { "X-Empty": "" };
      expect(getHeader(headers, "x-empty")).toBe("");
    });

    it("does not leak Object.prototype properties or confuse a 'get' header with Headers", () => {
      const headers = {
        get: "literal-get-header",
      };

      expect(getHeader(headers, "get")).toBe("literal-get-header");
      expect(getHeader(headers, "GET")).toBe("literal-get-header");
      expect(getHeader(headers, "toString")).toBeUndefined();
      expect(getHeader(headers, "constructor")).toBeUndefined();
      expect(getHeader(headers, "")).toBeUndefined();
    });
  });
});
