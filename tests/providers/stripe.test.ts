import { describe, expect, it } from "vitest";
import { hmacSign } from "../../src/core/crypto.js";
import { bytesToHex, concatBytes, toBytes } from "../../src/core/encoding.js";
import { stripeProvider, verifyWebhook } from "../../src/index.js";

describe("stripe provider", () => {
  const SECRET = "whsec_test_stripe_secret_123";
  const NOW = 1_700_000_000;
  const PAYLOAD_STR = '{"id":"evt_123","type":"payment_intent.succeeded"}';

  async function signStripe(
    payload: string | Uint8Array | ArrayBuffer,
    secret: string,
    timestamp: number,
  ): Promise<string> {
    const signed = concatBytes(toBytes(`${timestamp}.`), toBytes(payload));
    const digest = await hmacSign("SHA-256", secret, signed);
    return bytesToHex(digest);
  }

  it("verifies valid signatures for string, Uint8Array, and ArrayBuffer payloads", async () => {
    const sig = await signStripe(PAYLOAD_STR, SECRET, NOW);
    const header = `t=${NOW},v1=${sig}`;

    // string payload via verifyWebhook
    const strResult = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: { "stripe-signature": header },
      secret: SECRET,
      now: NOW,
    });
    expect(strResult).toEqual({ ok: true, provider: "stripe", timestamp: NOW });

    // Uint8Array payload via direct adapter
    const bytesPayload = toBytes(PAYLOAD_STR);
    const bytesResult = await stripeProvider.verify({
      payload: bytesPayload,
      headers: { "stripe-signature": header },
      secret: SECRET,
      now: NOW,
    });
    expect(bytesResult).toEqual({ ok: true, provider: "stripe", timestamp: NOW });

    // ArrayBuffer payload
    const bufferCopy = new Uint8Array(bytesPayload).buffer;
    const bufResult = await verifyWebhook("stripe", {
      payload: bufferCopy,
      headers: { "stripe-signature": header },
      secret: SECRET,
      now: NOW,
    });
    expect(bufResult).toEqual({ ok: true, provider: "stripe", timestamp: NOW });
  });

  it("supports multiple v1 signatures for secret rotation and ignores unknown schemes like v0", async () => {
    const oldSig = await signStripe(PAYLOAD_STR, "whsec_old_rotated", NOW);
    const currentSig = await signStripe(PAYLOAD_STR, SECRET, NOW);

    const header = `t=${NOW},v1=${oldSig},v1=${currentSig},v0=deadbeef`;
    const result = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: { "stripe-signature": header },
      secret: SECRET,
      now: NOW,
    });
    expect(result).toEqual({ ok: true, provider: "stripe", timestamp: NOW });

    // Succeeds even if an earlier v1 entry has invalid hex while a later v1 matches
    const mixedHeader = `t=${NOW}, v1=not-hex, v1=${currentSig}`;
    const mixedResult = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: { "stripe-signature": mixedHeader },
      secret: SECRET,
      now: NOW,
    });
    expect(mixedResult).toEqual({ ok: true, provider: "stripe", timestamp: NOW });

    // Fails when multiple v1 signatures exist and none match
    const noneMatch = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: { "stripe-signature": `t=${NOW},v1=${oldSig},v1=${oldSig}` },
      secret: SECRET,
      now: NOW,
    });
    expect(noneMatch.ok).toBe(false);
    if (!noneMatch.ok) {
      expect(noneMatch.reason).toBe("INVALID_SIGNATURE");
    }
  });

  it("handles case-insensitive Headers instances and plain objects (including string[])", async () => {
    const sig = await signStripe(PAYLOAD_STR, SECRET, NOW);
    const header = `t=${NOW},v1=${sig}`;

    const fetchHeaders = new Headers({ "Stripe-Signature": header });
    const webResult = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: fetchHeaders,
      secret: SECRET,
      now: NOW,
    });
    expect(webResult).toEqual({ ok: true, provider: "stripe", timestamp: NOW });

    const plainResult = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: { "STRIPE-SIGNATURE": [header, "ignored"] },
      secret: SECRET,
      now: NOW,
    });
    expect(plainResult).toEqual({ ok: true, provider: "stripe", timestamp: NOW });
  });

  it("rejects tampered payloads, wrong secrets, and empty secrets", async () => {
    const sig = await signStripe(PAYLOAD_STR, SECRET, NOW);
    const headers = { "stripe-signature": `t=${NOW},v1=${sig}` };

    const tampered = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR + " ",
      headers,
      secret: SECRET,
      now: NOW,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) {
      expect(tampered.reason).toBe("INVALID_SIGNATURE");
    }

    const wrongSecret = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers,
      secret: "whsec_wrong_secret",
      now: NOW,
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) {
      expect(wrongSecret.reason).toBe("INVALID_SIGNATURE");
    }

    const emptySecret = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers,
      secret: "",
      now: NOW,
    });
    expect(emptySecret.ok).toBe(false);
    if (!emptySecret.ok) {
      expect(emptySecret.reason).toBe("INVALID_SECRET");
    }
  });

  it("rejects missing and malformed headers", async () => {
    const missing = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: {},
      secret: SECRET,
      now: NOW,
    });
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.reason).toBe("MISSING_HEADER");
    }

    const malformedHeaders = [
      "invalid-format",
      `t=${NOW}`, // missing v1
      `v1=${"a".repeat(64)}`, // missing t
      `t=notanumber,v1=${"a".repeat(64)}`,
      `t=${NOW},v1=`, // empty v1
      `t=${NOW},t=${NOW + 1},v1=${"a".repeat(64)}`, // duplicate t
    ];

    for (const badHeader of malformedHeaders) {
      const result = await verifyWebhook("stripe", {
        payload: PAYLOAD_STR,
        headers: { "stripe-signature": badHeader },
        secret: SECRET,
        now: NOW,
      });
      expect(result.ok, `expected failure for ${badHeader}`).toBe(false);
      if (!result.ok) {
        expect(result.reason).toBe("INVALID_HEADER_FORMAT");
      }
    }
  });

  it("prevents replay attacks with expired/future timestamps and supports toleranceSeconds=0", async () => {
    const expiredTs = NOW - 301;
    const expiredSig = await signStripe(PAYLOAD_STR, SECRET, expiredTs);
    const expired = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: { "stripe-signature": `t=${expiredTs},v1=${expiredSig}` },
      secret: SECRET,
      now: NOW,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) {
      expect(expired.reason).toBe("EXPIRED_TIMESTAMP");
    }

    const futureTs = NOW + 301;
    const futureSig = await signStripe(PAYLOAD_STR, SECRET, futureTs);
    const future = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: { "stripe-signature": `t=${futureTs},v1=${futureSig}` },
      secret: SECRET,
      now: NOW,
    });
    expect(future.ok).toBe(false);
    if (!future.ok) {
      expect(future.reason).toBe("FUTURE_TIMESTAMP");
    }

    // Disabling tolerance allows older timestamps
    const disabledTolerance = await verifyWebhook("stripe", {
      payload: PAYLOAD_STR,
      headers: { "stripe-signature": `t=${expiredTs},v1=${expiredSig}` },
      secret: SECRET,
      toleranceSeconds: 0,
      now: NOW,
    });
    expect(disabledTolerance).toEqual({
      ok: true,
      provider: "stripe",
      timestamp: expiredTs,
    });
  });
});
