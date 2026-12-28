import { describe, expect, it } from "vitest";
import { bytesToHex, concatBytes, toBytes } from "../../src/core/encoding.js";
import { discordProvider, verifyWebhook } from "../../src/index.js";

describe("discord provider", () => {
  const NOW = 1_700_000_000;
  const PAYLOAD_STR = '{"id":"123456","type":1}';

  async function generateDiscordKeyPair(): Promise<{
    publicKeyHex: string;
    privateKey: CryptoKey;
  }> {
    const keyPair = (await globalThis.crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;

    const rawPublicKey = await globalThis.crypto.subtle.exportKey(
      "raw",
      keyPair.publicKey,
    );
    return {
      publicKeyHex: bytesToHex(new Uint8Array(rawPublicKey)),
      privateKey: keyPair.privateKey,
    };
  }

  async function signDiscord(
    payload: string | Uint8Array | ArrayBuffer,
    privateKey: CryptoKey,
    timestamp: number,
  ): Promise<string> {
    const signed = concatBytes(toBytes(String(timestamp)), toBytes(payload));
    const copy = new Uint8Array(signed.byteLength);
    copy.set(signed);
    const sig = await globalThis.crypto.subtle.sign(
      "Ed25519",
      privateKey,
      copy,
    );
    return bytesToHex(new Uint8Array(sig));
  }

  it("verifies valid Ed25519 signatures for string, Uint8Array, and ArrayBuffer payloads", async () => {
    const { publicKeyHex, privateKey } = await generateDiscordKeyPair();
    const signature = await signDiscord(PAYLOAD_STR, privateKey, NOW);
    const headers = {
      "x-signature-ed25519": signature,
      "x-signature-timestamp": String(NOW),
    };

    const strResult = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers,
      secret: publicKeyHex,
      now: NOW,
    });
    expect(strResult).toEqual({ ok: true, provider: "discord", timestamp: NOW });

    const bytesPayload = toBytes(PAYLOAD_STR);
    const bytesResult = await discordProvider.verify({
      payload: bytesPayload,
      headers,
      secret: publicKeyHex,
      now: NOW,
    });
    expect(bytesResult).toEqual({
      ok: true,
      provider: "discord",
      timestamp: NOW,
    });

    const bufResult = await verifyWebhook("discord", {
      payload: new Uint8Array(bytesPayload).buffer,
      headers,
      secret: publicKeyHex,
      now: NOW,
    });
    expect(bufResult).toEqual({ ok: true, provider: "discord", timestamp: NOW });
  });

  it("handles case-insensitive Headers instances and plain objects", async () => {
    const { publicKeyHex, privateKey } = await generateDiscordKeyPair();
    const signature = await signDiscord(PAYLOAD_STR, privateKey, NOW);

    const webResult = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers: new Headers({
        "X-Signature-Ed25519": signature,
        "X-Signature-Timestamp": String(NOW),
      }),
      secret: publicKeyHex,
      now: NOW,
    });
    expect(webResult).toEqual({ ok: true, provider: "discord", timestamp: NOW });

    const plainResult = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers: {
        "X-SIGNATURE-ED25519": [signature],
        "X-SIGNATURE-TIMESTAMP": [String(NOW)],
      },
      secret: publicKeyHex,
      now: NOW,
    });
    expect(plainResult).toEqual({
      ok: true,
      provider: "discord",
      timestamp: NOW,
    });
  });

  it("rejects tampered payload, wrong public key, and invalid public key format", async () => {
    const pairA = await generateDiscordKeyPair();
    const pairB = await generateDiscordKeyPair();
    const signature = await signDiscord(PAYLOAD_STR, pairA.privateKey, NOW);
    const headers = {
      "x-signature-ed25519": signature,
      "x-signature-timestamp": String(NOW),
    };

    const tampered = await verifyWebhook("discord", {
      payload: '{"id":"123456","type":2}',
      headers,
      secret: pairA.publicKeyHex,
      now: NOW,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) {
      expect(tampered.reason).toBe("INVALID_SIGNATURE");
    }

    const wrongKey = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers,
      secret: pairB.publicKeyHex,
      now: NOW,
    });
    expect(wrongKey.ok).toBe(false);
    if (!wrongKey.ok) {
      expect(wrongKey.reason).toBe("INVALID_SIGNATURE");
    }

    for (const badSecret of ["", "not-hex", "ab".repeat(31), "ab".repeat(33)]) {
      const invalidSecret = await verifyWebhook("discord", {
        payload: PAYLOAD_STR,
        headers,
        secret: badSecret,
        now: NOW,
      });
      expect(invalidSecret.ok).toBe(false);
      if (!invalidSecret.ok) {
        expect(invalidSecret.reason).toBe("INVALID_SECRET");
      }
    }
  });

  it("rejects missing and malformed headers", async () => {
    const { publicKeyHex, privateKey } = await generateDiscordKeyPair();
    const signature = await signDiscord(PAYLOAD_STR, privateKey, NOW);

    const missingSig = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers: { "x-signature-timestamp": String(NOW) },
      secret: publicKeyHex,
      now: NOW,
    });
    expect(missingSig.ok).toBe(false);
    if (!missingSig.ok) {
      expect(missingSig.reason).toBe("MISSING_HEADER");
    }

    const missingTs = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers: { "x-signature-ed25519": signature },
      secret: publicKeyHex,
      now: NOW,
    });
    expect(missingTs.ok).toBe(false);
    if (!missingTs.ok) {
      expect(missingTs.reason).toBe("MISSING_HEADER");
    }

    const badTs = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers: {
        "x-signature-ed25519": signature,
        "x-signature-timestamp": "invalid",
      },
      secret: publicKeyHex,
      now: NOW,
    });
    expect(badTs.ok).toBe(false);
    if (!badTs.ok) {
      expect(badTs.reason).toBe("INVALID_HEADER_FORMAT");
    }

    for (const badSig of ["not-hex", "ab".repeat(63), "ab".repeat(65)]) {
      const malformedSig = await verifyWebhook("discord", {
        payload: PAYLOAD_STR,
        headers: {
          "x-signature-ed25519": badSig,
          "x-signature-timestamp": String(NOW),
        },
        secret: publicKeyHex,
        now: NOW,
      });
      expect(malformedSig.ok).toBe(false);
      if (!malformedSig.ok) {
        expect(malformedSig.reason).toBe("INVALID_HEADER_FORMAT");
      }
    }
  });

  it("prevents replay attacks with expired/future timestamps and supports toleranceSeconds=0", async () => {
    const { publicKeyHex, privateKey } = await generateDiscordKeyPair();

    const expiredTs = NOW - 301;
    const expiredSig = await signDiscord(PAYLOAD_STR, privateKey, expiredTs);
    const expired = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers: {
        "x-signature-ed25519": expiredSig,
        "x-signature-timestamp": String(expiredTs),
      },
      secret: publicKeyHex,
      now: NOW,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) {
      expect(expired.reason).toBe("EXPIRED_TIMESTAMP");
    }

    const futureTs = NOW + 301;
    const futureSig = await signDiscord(PAYLOAD_STR, privateKey, futureTs);
    const future = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers: {
        "x-signature-ed25519": futureSig,
        "x-signature-timestamp": String(futureTs),
      },
      secret: publicKeyHex,
      now: NOW,
    });
    expect(future.ok).toBe(false);
    if (!future.ok) {
      expect(future.reason).toBe("FUTURE_TIMESTAMP");
    }

    const bypass = await verifyWebhook("discord", {
      payload: PAYLOAD_STR,
      headers: {
        "x-signature-ed25519": expiredSig,
        "x-signature-timestamp": String(expiredTs),
      },
      secret: publicKeyHex,
      toleranceSeconds: 0,
      now: NOW,
    });
    expect(bypass).toEqual({
      ok: true,
      provider: "discord",
      timestamp: expiredTs,
    });
  });
});
