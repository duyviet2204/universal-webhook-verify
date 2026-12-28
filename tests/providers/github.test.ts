import { describe, expect, it } from "vitest";
import { hmacSign } from "../../src/core/crypto.js";
import { bytesToHex, toBytes } from "../../src/core/encoding.js";
import { githubProvider, verifyWebhook } from "../../src/index.js";

describe("github provider", () => {
  const SECRET = "gh_webhook_secret_456";
  const PAYLOAD_STR = '{"action":"opened","pull_request":{"id":42}}';

  async function signGitHub(
    payload: string | Uint8Array | ArrayBuffer,
    secret: string,
  ): Promise<string> {
    const digest = await hmacSign("SHA-256", secret, toBytes(payload));
    return `sha256=${bytesToHex(digest)}`;
  }

  it("verifies valid signatures for string, Uint8Array, and ArrayBuffer payloads", async () => {
    const signature = await signGitHub(PAYLOAD_STR, SECRET);

    const strResult = await verifyWebhook("github", {
      payload: PAYLOAD_STR,
      headers: { "x-hub-signature-256": signature },
      secret: SECRET,
    });
    expect(strResult).toEqual({ ok: true, provider: "github" });

    const bytesPayload = toBytes(PAYLOAD_STR);
    const bytesResult = await githubProvider.verify({
      payload: bytesPayload,
      headers: { "x-hub-signature-256": signature },
      secret: SECRET,
    });
    expect(bytesResult).toEqual({ ok: true, provider: "github" });

    const bufResult = await verifyWebhook("github", {
      payload: new Uint8Array(bytesPayload).buffer,
      headers: { "x-hub-signature-256": signature },
      secret: SECRET,
    });
    expect(bufResult).toEqual({ ok: true, provider: "github" });
  });

  it("handles case-insensitive Headers instances and plain objects", async () => {
    const signature = await signGitHub(PAYLOAD_STR, SECRET);

    const webResult = await verifyWebhook("github", {
      payload: PAYLOAD_STR,
      headers: new Headers({ "X-Hub-Signature-256": signature }),
      secret: SECRET,
    });
    expect(webResult).toEqual({ ok: true, provider: "github" });

    const plainResult = await verifyWebhook("github", {
      payload: PAYLOAD_STR,
      headers: { "X-HUB-SIGNATURE-256": [signature] },
      secret: SECRET,
    });
    expect(plainResult).toEqual({ ok: true, provider: "github" });
  });

  it("rejects tampered payload, wrong secret, invalid hex digest, and empty secret", async () => {
    const signature = await signGitHub(PAYLOAD_STR, SECRET);

    const tampered = await verifyWebhook("github", {
      payload: '{"action":"closed","pull_request":{"id":42}}',
      headers: { "x-hub-signature-256": signature },
      secret: SECRET,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) {
      expect(tampered.reason).toBe("INVALID_SIGNATURE");
    }

    const wrongSecret = await verifyWebhook("github", {
      payload: PAYLOAD_STR,
      headers: { "x-hub-signature-256": signature },
      secret: "wrong_secret",
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) {
      expect(wrongSecret.reason).toBe("INVALID_SIGNATURE");
    }

    const invalidHex = await verifyWebhook("github", {
      payload: PAYLOAD_STR,
      headers: { "x-hub-signature-256": "sha256=not-hex!" },
      secret: SECRET,
    });
    expect(invalidHex.ok).toBe(false);
    if (!invalidHex.ok) {
      expect(invalidHex.reason).toBe("INVALID_SIGNATURE");
    }

    const emptySecret = await verifyWebhook("github", {
      payload: PAYLOAD_STR,
      headers: { "x-hub-signature-256": signature },
      secret: "",
    });
    expect(emptySecret.ok).toBe(false);
    if (!emptySecret.ok) {
      expect(emptySecret.reason).toBe("INVALID_SECRET");
    }
  });

  it("rejects missing and malformed headers", async () => {
    const missing = await verifyWebhook("github", {
      payload: PAYLOAD_STR,
      headers: {},
      secret: SECRET,
    });
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.reason).toBe("MISSING_HEADER");
    }

    for (const badHeader of ["sha256=", "sha1=abcdef", "abcdef1234"]) {
      const malformed = await verifyWebhook("github", {
        payload: PAYLOAD_STR,
        headers: { "x-hub-signature-256": badHeader },
        secret: SECRET,
      });
      expect(malformed.ok).toBe(false);
      if (!malformed.ok) {
        expect(malformed.reason).toBe("INVALID_HEADER_FORMAT");
      }
    }
  });
});
