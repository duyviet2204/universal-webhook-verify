import { describe, expect, it } from "vitest";
import { hmacSign } from "../../src/core/crypto.js";
import { bytesToBase64, toBytes } from "../../src/core/encoding.js";
import { shopifyProvider, verifyWebhook } from "../../src/index.js";

describe("shopify provider", () => {
  const SECRET = "shpss_test_shopify_secret_789";
  const PAYLOAD_STR = '{"id":820982911946154508,"email":"jon@doe.ca"}';

  async function signShopify(
    payload: string | Uint8Array | ArrayBuffer,
    secret: string,
  ): Promise<string> {
    const digest = await hmacSign("SHA-256", secret, toBytes(payload));
    return bytesToBase64(digest);
  }

  it("verifies valid signatures for string, Uint8Array, and ArrayBuffer payloads", async () => {
    const signature = await signShopify(PAYLOAD_STR, SECRET);

    const strResult = await verifyWebhook("shopify", {
      payload: PAYLOAD_STR,
      headers: { "x-shopify-hmac-sha256": signature },
      secret: SECRET,
    });
    expect(strResult).toEqual({ ok: true, provider: "shopify" });

    const bytesPayload = toBytes(PAYLOAD_STR);
    const bytesResult = await shopifyProvider.verify({
      payload: bytesPayload,
      headers: { "x-shopify-hmac-sha256": signature },
      secret: SECRET,
    });
    expect(bytesResult).toEqual({ ok: true, provider: "shopify" });

    const bufResult = await verifyWebhook("shopify", {
      payload: new Uint8Array(bytesPayload).buffer,
      headers: { "x-shopify-hmac-sha256": signature },
      secret: SECRET,
    });
    expect(bufResult).toEqual({ ok: true, provider: "shopify" });
  });

  it("handles case-insensitive Headers instances and plain objects", async () => {
    const signature = await signShopify(PAYLOAD_STR, SECRET);

    const webResult = await verifyWebhook("shopify", {
      payload: PAYLOAD_STR,
      headers: new Headers({ "X-Shopify-Hmac-Sha256": signature }),
      secret: SECRET,
    });
    expect(webResult).toEqual({ ok: true, provider: "shopify" });

    const plainResult = await verifyWebhook("shopify", {
      payload: PAYLOAD_STR,
      headers: { "X-SHOPIFY-HMAC-SHA256": [signature] },
      secret: SECRET,
    });
    expect(plainResult).toEqual({ ok: true, provider: "shopify" });
  });

  it("rejects tampered payload, wrong secret, and empty secret", async () => {
    const signature = await signShopify(PAYLOAD_STR, SECRET);

    const tampered = await verifyWebhook("shopify", {
      payload: '{"id":820982911946154509,"email":"jon@doe.ca"}',
      headers: { "x-shopify-hmac-sha256": signature },
      secret: SECRET,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) {
      expect(tampered.reason).toBe("INVALID_SIGNATURE");
    }

    const wrongSecret = await verifyWebhook("shopify", {
      payload: PAYLOAD_STR,
      headers: { "x-shopify-hmac-sha256": signature },
      secret: "shpss_wrong",
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) {
      expect(wrongSecret.reason).toBe("INVALID_SIGNATURE");
    }

    const emptySecret = await verifyWebhook("shopify", {
      payload: PAYLOAD_STR,
      headers: { "x-shopify-hmac-sha256": signature },
      secret: "",
    });
    expect(emptySecret.ok).toBe(false);
    if (!emptySecret.ok) {
      expect(emptySecret.reason).toBe("INVALID_SECRET");
    }
  });

  it("rejects missing and malformed base64 headers", async () => {
    const missing = await verifyWebhook("shopify", {
      payload: PAYLOAD_STR,
      headers: {},
      secret: SECRET,
    });
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.reason).toBe("MISSING_HEADER");
    }

    for (const badHeader of ["not-base64!!!", "abc", "SGVs bG8=", "AB=="]) {
      const malformed = await verifyWebhook("shopify", {
        payload: PAYLOAD_STR,
        headers: { "x-shopify-hmac-sha256": badHeader },
        secret: SECRET,
      });
      expect(malformed.ok).toBe(false);
      if (!malformed.ok) {
        expect(malformed.reason).toBe("INVALID_HEADER_FORMAT");
      }
    }
  });
});
