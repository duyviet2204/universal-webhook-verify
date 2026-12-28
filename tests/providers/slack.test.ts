import { describe, expect, it } from "vitest";
import { hmacSign } from "../../src/core/crypto.js";
import { bytesToHex, concatBytes, toBytes } from "../../src/core/encoding.js";
import { slackProvider, verifyWebhook } from "../../src/index.js";

describe("slack provider", () => {
  const SECRET = "8f742231b10e8888abcd99yyyzzz85a5";
  const NOW = 1_531_420_618;
  const PAYLOAD_STR =
    "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&command=%2Fweather";

  async function signSlack(
    payload: string | Uint8Array | ArrayBuffer,
    secret: string,
    timestamp: number,
  ): Promise<string> {
    const signed = concatBytes(toBytes(`v0:${timestamp}:`), toBytes(payload));
    const digest = await hmacSign("SHA-256", secret, signed);
    return `v0=${bytesToHex(digest)}`;
  }

  it("verifies valid signatures for string, Uint8Array, and ArrayBuffer payloads", async () => {
    const signature = await signSlack(PAYLOAD_STR, SECRET, NOW);
    const headers = {
      "x-slack-signature": signature,
      "x-slack-request-timestamp": String(NOW),
    };

    const strResult = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers,
      secret: SECRET,
      now: NOW,
    });
    expect(strResult).toEqual({ ok: true, provider: "slack", timestamp: NOW });

    const bytesPayload = toBytes(PAYLOAD_STR);
    const bytesResult = await slackProvider.verify({
      payload: bytesPayload,
      headers,
      secret: SECRET,
      now: NOW,
    });
    expect(bytesResult).toEqual({ ok: true, provider: "slack", timestamp: NOW });

    const bufResult = await verifyWebhook("slack", {
      payload: new Uint8Array(bytesPayload).buffer,
      headers,
      secret: SECRET,
      now: NOW,
    });
    expect(bufResult).toEqual({ ok: true, provider: "slack", timestamp: NOW });
  });

  it("handles case-insensitive Headers instances and plain objects", async () => {
    const signature = await signSlack(PAYLOAD_STR, SECRET, NOW);

    const webResult = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers: new Headers({
        "X-Slack-Signature": signature,
        "X-Slack-Request-Timestamp": String(NOW),
      }),
      secret: SECRET,
      now: NOW,
    });
    expect(webResult).toEqual({ ok: true, provider: "slack", timestamp: NOW });

    const plainResult = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers: {
        "X-SLACK-SIGNATURE": [signature],
        "X-SLACK-REQUEST-TIMESTAMP": [String(NOW)],
      },
      secret: SECRET,
      now: NOW,
    });
    expect(plainResult).toEqual({ ok: true, provider: "slack", timestamp: NOW });
  });

  it("rejects tampered payload, wrong secret, and empty secret", async () => {
    const signature = await signSlack(PAYLOAD_STR, SECRET, NOW);
    const headers = {
      "x-slack-signature": signature,
      "x-slack-request-timestamp": String(NOW),
    };

    const tampered = await verifyWebhook("slack", {
      payload: PAYLOAD_STR + "&tampered=1",
      headers,
      secret: SECRET,
      now: NOW,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) {
      expect(tampered.reason).toBe("INVALID_SIGNATURE");
    }

    const wrongSecret = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers,
      secret: "wrong_slack_secret",
      now: NOW,
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) {
      expect(wrongSecret.reason).toBe("INVALID_SIGNATURE");
    }

    const emptySecret = await verifyWebhook("slack", {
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
    const signature = await signSlack(PAYLOAD_STR, SECRET, NOW);

    const missingSig = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers: { "x-slack-request-timestamp": String(NOW) },
      secret: SECRET,
      now: NOW,
    });
    expect(missingSig.ok).toBe(false);
    if (!missingSig.ok) {
      expect(missingSig.reason).toBe("MISSING_HEADER");
    }

    const missingTs = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers: { "x-slack-signature": signature },
      secret: SECRET,
      now: NOW,
    });
    expect(missingTs.ok).toBe(false);
    if (!missingTs.ok) {
      expect(missingTs.reason).toBe("MISSING_HEADER");
    }

    const badPrefix = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers: {
        "x-slack-signature": "v1=abcdef",
        "x-slack-request-timestamp": String(NOW),
      },
      secret: SECRET,
      now: NOW,
    });
    expect(badPrefix.ok).toBe(false);
    if (!badPrefix.ok) {
      expect(badPrefix.reason).toBe("INVALID_HEADER_FORMAT");
    }

    const badTimestamp = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers: {
        "x-slack-signature": signature,
        "x-slack-request-timestamp": "not-a-timestamp",
      },
      secret: SECRET,
      now: NOW,
    });
    expect(badTimestamp.ok).toBe(false);
    if (!badTimestamp.ok) {
      expect(badTimestamp.reason).toBe("INVALID_HEADER_FORMAT");
    }
  });

  it("prevents replay attacks with expired/future timestamps and supports toleranceSeconds=0", async () => {
    const expiredTs = NOW - 301;
    const expiredSig = await signSlack(PAYLOAD_STR, SECRET, expiredTs);
    const expired = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers: {
        "x-slack-signature": expiredSig,
        "x-slack-request-timestamp": String(expiredTs),
      },
      secret: SECRET,
      now: NOW,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) {
      expect(expired.reason).toBe("EXPIRED_TIMESTAMP");
    }

    const futureTs = NOW + 301;
    const futureSig = await signSlack(PAYLOAD_STR, SECRET, futureTs);
    const future = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers: {
        "x-slack-signature": futureSig,
        "x-slack-request-timestamp": String(futureTs),
      },
      secret: SECRET,
      now: NOW,
    });
    expect(future.ok).toBe(false);
    if (!future.ok) {
      expect(future.reason).toBe("FUTURE_TIMESTAMP");
    }

    const bypass = await verifyWebhook("slack", {
      payload: PAYLOAD_STR,
      headers: {
        "x-slack-signature": expiredSig,
        "x-slack-request-timestamp": String(expiredTs),
      },
      secret: SECRET,
      toleranceSeconds: 0,
      now: NOW,
    });
    expect(bypass).toEqual({ ok: true, provider: "slack", timestamp: expiredTs });
  });
});
