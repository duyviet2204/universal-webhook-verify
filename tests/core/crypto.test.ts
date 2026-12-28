import { describe, expect, it } from "vitest";
import {
  hmacSign,
  timingSafeEqual,
  verifyEd25519,
  verifyHmacBase64,
  verifyHmacHex,
} from "../../src/core/crypto.js";
import {
  bytesToBase64,
  bytesToHex,
  toBytes,
} from "../../src/core/encoding.js";

describe("crypto", () => {
  describe("timingSafeEqual", () => {
    it("returns true for identical byte arrays including empty arrays", () => {
      expect(timingSafeEqual(new Uint8Array([]), new Uint8Array([]))).toBe(
        true,
      );
      expect(
        timingSafeEqual(
          new Uint8Array([1, 2, 3, 255]),
          new Uint8Array([1, 2, 3, 255]),
        ),
      ).toBe(true);
    });

    it("returns false when any bit differs at start, middle, or end", () => {
      const base = new Uint8Array([0x10, 0x20, 0x30, 0x40]);
      expect(timingSafeEqual(base, new Uint8Array([0x11, 0x20, 0x30, 0x40]))).toBe(false);
      expect(timingSafeEqual(base, new Uint8Array([0x10, 0x21, 0x30, 0x40]))).toBe(false);
      expect(timingSafeEqual(base, new Uint8Array([0x10, 0x20, 0x30, 0x41]))).toBe(false);
    });

    it("returns false safely on length mismatch in all directions", () => {
      const short = new Uint8Array([1, 2, 3]);
      const long = new Uint8Array([1, 2, 3, 4]);
      const empty = new Uint8Array([]);

      expect(timingSafeEqual(short, long)).toBe(false);
      expect(timingSafeEqual(long, short)).toBe(false);
      expect(timingSafeEqual(short, empty)).toBe(false);
      expect(timingSafeEqual(empty, short)).toBe(false);
    });
  });

  describe("HMAC (SHA-256, SHA-1, SHA-512)", () => {
    // RFC 2202 & RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
    const rfcSecret = "Jefe";
    const rfcData = toBytes("what do ya want for nothing?");

    const rfcVectors = [
      {
        algorithm: "SHA-256" as const,
        expectedHex:
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        expectedByteLength: 32,
      },
      {
        algorithm: "SHA-1" as const,
        expectedHex: "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        expectedByteLength: 20,
      },
      {
        algorithm: "SHA-512" as const,
        expectedHex:
          "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        expectedByteLength: 64,
      },
    ];

    for (const { algorithm, expectedHex, expectedByteLength } of rfcVectors) {
      it(`computes and verifies RFC vector for HMAC-${algorithm} (hex and base64)`, async () => {
        const digest = await hmacSign(algorithm, rfcSecret, rfcData);
        expect(digest.byteLength).toBe(expectedByteLength);
        expect(bytesToHex(digest)).toBe(expectedHex);

        // Hex verification (lowercase and uppercase)
        expect(
          await verifyHmacHex(algorithm, rfcSecret, rfcData, expectedHex),
        ).toBe(true);
        expect(
          await verifyHmacHex(
            algorithm,
            toBytes(rfcSecret),
            rfcData,
            expectedHex.toUpperCase(),
          ),
        ).toBe(true);

        // Base64 verification
        const expectedBase64 = bytesToBase64(digest);
        expect(
          await verifyHmacBase64(algorithm, rfcSecret, rfcData, expectedBase64),
        ).toBe(true);
        expect(
          await verifyHmacBase64(
            algorithm,
            toBytes(rfcSecret),
            rfcData,
            expectedBase64,
          ),
        ).toBe(true);
      });
    }

    it("supports empty payloads and subarray Uint8Array slices", async () => {
      const emptyDigest = await hmacSign("SHA-256", "secret", new Uint8Array(0));
      expect(
        await verifyHmacHex(
          "SHA-256",
          "secret",
          new Uint8Array(0),
          bytesToHex(emptyDigest),
        ),
      ).toBe(true);

      const paddedPayload = toBytes("PREFIX{\"ok\":true}SUFFIX");
      const slicedPayload = paddedPayload.subarray(6, 17); // '{"ok":true}'
      const paddedSecret = toBytes("XXmy-secretYY");
      const slicedSecret = paddedSecret.subarray(2, 11); // 'my-secret'

      const directDigest = await hmacSign(
        "SHA-256",
        "my-secret",
        toBytes('{"ok":true}'),
      );
      expect(
        await verifyHmacHex(
          "SHA-256",
          slicedSecret,
          slicedPayload,
          bytesToHex(directDigest),
        ),
      ).toBe(true);
    });

    it("rejects tampered payloads, wrong secrets, and malformed hex/base64 signatures", async () => {
      const digest = await hmacSign("SHA-256", rfcSecret, rfcData);
      const validHex = bytesToHex(digest);
      const validBase64 = bytesToBase64(digest);

      // Flip the last hex nibble
      const flippedHex =
        validHex.slice(0, -1) + (validHex.endsWith("0") ? "1" : "0");

      expect(
        await verifyHmacHex("SHA-256", rfcSecret, toBytes("tampered"), validHex),
      ).toBe(false);
      expect(
        await verifyHmacHex("SHA-256", "wrong-secret", rfcData, validHex),
      ).toBe(false);
      expect(
        await verifyHmacHex("SHA-256", rfcSecret, rfcData, flippedHex),
      ).toBe(false);
      expect(
        await verifyHmacHex("SHA-256", rfcSecret, rfcData, validHex.slice(0, 62)),
      ).toBe(false);
      expect(
        await verifyHmacHex("SHA-256", rfcSecret, rfcData, validHex + "00"),
      ).toBe(false);
      expect(await verifyHmacHex("SHA-256", rfcSecret, rfcData, "")).toBe(false);
      expect(
        await verifyHmacHex("SHA-256", rfcSecret, rfcData, "not-valid-hex!"),
      ).toBe(false);
      expect(await verifyHmacHex("SHA-256", "", rfcData, validHex)).toBe(false);
      expect(
        await verifyHmacHex("SHA-256", new Uint8Array(0), rfcData, validHex),
      ).toBe(false);

      // Base64 failure cases
      expect(
        await verifyHmacBase64(
          "SHA-256",
          rfcSecret,
          toBytes("tampered"),
          validBase64,
        ),
      ).toBe(false);
      expect(
        await verifyHmacBase64("SHA-256", "wrong-secret", rfcData, validBase64),
      ).toBe(false);
      expect(await verifyHmacBase64("SHA-256", rfcSecret, rfcData, "")).toBe(
        false,
      );
      expect(
        await verifyHmacBase64("SHA-256", rfcSecret, rfcData, "not valid!"),
      ).toBe(false);
      expect(
        await verifyHmacBase64("SHA-256", rfcSecret, rfcData, "AB=="),
      ).toBe(false);
      expect(await verifyHmacBase64("SHA-256", "", rfcData, validBase64)).toBe(
        false,
      );
    });

    it("throws from hmacSign when given an empty secret", async () => {
      await expect(hmacSign("SHA-256", "", rfcData)).rejects.toThrow();
      await expect(
        hmacSign("SHA-256", new Uint8Array(0), rfcData),
      ).rejects.toThrow();
    });
  });

  describe("Ed25519", () => {
    async function generateEd25519Pair(): Promise<{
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

    async function signEd25519Hex(
      privateKey: CryptoKey,
      data: Uint8Array,
    ): Promise<string> {
      const copy = new Uint8Array(data.byteLength);
      copy.set(data);
      const signature = await globalThis.crypto.subtle.sign(
        "Ed25519",
        privateKey,
        copy,
      );
      return bytesToHex(new Uint8Array(signature));
    }

    it("verifies valid signatures with dynamically generated Web Crypto keypairs", async () => {
      const { publicKeyHex, privateKey } = await generateEd25519Pair();
      const payload = toBytes('1700000000{"type":1}');
      const signatureHex = await signEd25519Hex(privateKey, payload);

      expect(publicKeyHex).toHaveLength(64);
      expect(signatureHex).toHaveLength(128);

      expect(await verifyEd25519(publicKeyHex, payload, signatureHex)).toBe(
        true,
      );
      // Uppercase hex inputs are also accepted
      expect(
        await verifyEd25519(
          publicKeyHex.toUpperCase(),
          payload,
          signatureHex.toUpperCase(),
        ),
      ).toBe(true);

      // Works with subarray Uint8Array payload
      const wrapped = toBytes('___1700000000{"type":1}___');
      const slice = wrapped.subarray(3, wrapped.length - 3);
      expect(await verifyEd25519(publicKeyHex, slice, signatureHex)).toBe(true);

      // Works with empty payload
      const emptySig = await signEd25519Hex(privateKey, new Uint8Array(0));
      expect(
        await verifyEd25519(publicKeyHex, new Uint8Array(0), emptySig),
      ).toBe(true);
    });

    it("rejects tampered payloads, wrong keys, and mutated signatures", async () => {
      const pairA = await generateEd25519Pair();
      const pairB = await generateEd25519Pair();
      const payload = toBytes('1700000000{"type":1}');
      const signatureHex = await signEd25519Hex(pairA.privateKey, payload);

      expect(
        await verifyEd25519(
          pairA.publicKeyHex,
          toBytes('1700000000{"type":2}'),
          signatureHex,
        ),
      ).toBe(false);

      expect(
        await verifyEd25519(pairB.publicKeyHex, payload, signatureHex),
      ).toBe(false);

      const flippedSig =
        signatureHex.slice(0, -1) + (signatureHex.endsWith("0") ? "1" : "0");
      expect(
        await verifyEd25519(pairA.publicKeyHex, payload, flippedSig),
      ).toBe(false);
    });

    it("gracefully returns false on malformed or wrong-length keys and signatures", async () => {
      const { publicKeyHex, privateKey } = await generateEd25519Pair();
      const payload = toBytes("hello");
      const signatureHex = await signEd25519Hex(privateKey, payload);

      // Malformed / wrong-length public keys
      expect(await verifyEd25519("", payload, signatureHex)).toBe(false);
      expect(await verifyEd25519("zz".repeat(32), payload, signatureHex)).toBe(
        false,
      );
      expect(
        await verifyEd25519(publicKeyHex.slice(0, 62), payload, signatureHex),
      ).toBe(false);
      expect(
        await verifyEd25519(publicKeyHex + "00", payload, signatureHex),
      ).toBe(false);

      // Malformed / wrong-length signatures
      expect(await verifyEd25519(publicKeyHex, payload, "")).toBe(false);
      expect(await verifyEd25519(publicKeyHex, payload, "gg".repeat(64))).toBe(
        false,
      );
      expect(
        await verifyEd25519(publicKeyHex, payload, signatureHex.slice(0, 126)),
      ).toBe(false);
      expect(
        await verifyEd25519(publicKeyHex, payload, signatureHex + "00"),
      ).toBe(false);
    });
  });
});
