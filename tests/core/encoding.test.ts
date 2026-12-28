import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  concatBytes,
  hexToBytes,
  toBytes,
} from "../../src/core/encoding.js";

describe("encoding", () => {
  describe("toBytes", () => {
    it("encodes ASCII and UTF-8 multibyte strings", () => {
      expect(toBytes("")).toEqual(new Uint8Array([]));
      expect(toBytes("hello")).toEqual(
        new Uint8Array([0x68, 0x65, 0x6c, 0x6c, 0x6f]),
      );
      // UTF-8 bytes for "café 🚀"
      expect(toBytes("café 🚀")).toEqual(
        new TextEncoder().encode("café 🚀"),
      );
    });

    it("preserves Uint8Array inputs including subarray views", () => {
      const backing = new Uint8Array([10, 20, 30, 40, 50]);
      const view = backing.subarray(1, 4);
      const result = toBytes(view);
      expect(result).toEqual(new Uint8Array([20, 30, 40]));
      expect(result.byteLength).toBe(3);
    });

    it("converts ArrayBuffer inputs to Uint8Array", () => {
      const buffer = new Uint8Array([1, 2, 3, 255]).buffer;
      expect(toBytes(buffer)).toEqual(new Uint8Array([1, 2, 3, 255]));
    });
  });

  describe("concatBytes", () => {
    it("concatenates multiple chunks and subarray views in order", () => {
      const full = new Uint8Array([0, 1, 2, 3, 4]);
      const a = full.subarray(1, 3);
      const b = new Uint8Array([]);
      const c = new Uint8Array([9, 10]);

      expect(concatBytes(a, b, c)).toEqual(new Uint8Array([1, 2, 9, 10]));
    });

    it("returns an empty Uint8Array when given no chunks", () => {
      expect(concatBytes()).toEqual(new Uint8Array([]));
    });
  });

  describe("bytesToHex and hexToBytes", () => {
    it("encodes bytes as lowercase hex with leading zeros", () => {
      expect(bytesToHex(new Uint8Array([]))).toBe("");
      expect(bytesToHex(new Uint8Array([0x00, 0x0a, 0x1f, 0xff]))).toBe(
        "000a1fff",
      );
    });

    it("decodes lowercase, uppercase, and mixed-case hex strings", () => {
      expect(hexToBytes("")).toEqual(new Uint8Array([]));
      expect(hexToBytes("000a1fff")).toEqual(
        new Uint8Array([0x00, 0x0a, 0x1f, 0xff]),
      );
      expect(hexToBytes("000A1FFF")).toEqual(
        new Uint8Array([0x00, 0x0a, 0x1f, 0xff]),
      );
      expect(hexToBytes("DeAdBeEf")).toEqual(
        new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
      );
    });

    it("round-trips all 256 possible byte values", () => {
      const allBytes = Uint8Array.from({ length: 256 }, (_, i) => i);
      const hex = bytesToHex(allBytes);
      expect(hex).toHaveLength(512);
      expect(hex).toBe(hex.toLowerCase());
      expect(hexToBytes(hex)).toEqual(allBytes);
    });

    it("returns null on malformed hex inputs without throwing", () => {
      const malformed = [
        "a",
        "abc",
        "12345",
        "zz",
        "0g",
        "ghij",
        "0xdeadbeef",
        " ab",
        "ab ",
        "ab cd",
        "ab\n",
        "\tab",
        "+1",
        "-1",
        "!@#$",
        "éé",
      ];

      for (const input of malformed) {
        expect(hexToBytes(input), `expected null for ${JSON.stringify(input)}`).toBeNull();
      }
    });
  });

  describe("bytesToBase64 and base64ToBytes", () => {
    it("matches RFC 4648 standard Base64 test vectors", () => {
      const vectors: ReadonlyArray<readonly [string, string]> = [
        ["", ""],
        ["f", "Zg=="],
        ["fo", "Zm8="],
        ["foo", "Zm9v"],
        ["foob", "Zm9vYg=="],
        ["fooba", "Zm9vYmE="],
        ["foobar", "Zm9vYmFy"],
      ];

      for (const [plain, encoded] of vectors) {
        const bytes = toBytes(plain);
        expect(bytesToBase64(bytes)).toBe(encoded);
        expect(base64ToBytes(encoded)).toEqual(bytes);
      }
    });

    it("round-trips all 256 byte values and large buffers (>64 KB)", () => {
      const allBytes = Uint8Array.from({ length: 256 }, (_, i) => i);
      expect(base64ToBytes(bytesToBase64(allBytes))).toEqual(allBytes);

      const large = Uint8Array.from({ length: 100_000 }, (_, i) => i & 0xff);
      const encoded = bytesToBase64(large);
      const decoded = base64ToBytes(encoded);
      expect(decoded).toEqual(large);
    });

    it("returns null on malformed, whitespace-containing, unpadded, or non-canonical base64", () => {
      const malformed = [
        "a",
        "ab",
        "abc",
        "SGVsbG8", // missing '=' padding
        "not valid", // whitespace that raw atob() would silently strip
        "SGVs bG8=", // embedded space
        " SGVsbG8=", // leading space
        "SGVsbG8= ", // trailing space
        "SGVsbG8=\n", // trailing newline
        "SGVs!G8=", // invalid character
        "SGVs-G8=", // base64url '-'
        "SGVs_G8=", // base64url '_'
        "====",
        "A===",
        "AA=A",
        "=AAA",
        "AAA==",
        "AB==", // non-canonical trailing bits (decodes to 0x00, canonical is "AA==")
        "AAB=", // non-canonical trailing bits (decodes to 0x00 0x00, canonical is "AAA=")
        "🚀===",
      ];

      for (const input of malformed) {
        expect(
          base64ToBytes(input),
          `expected null for ${JSON.stringify(input)}`,
        ).toBeNull();
      }
    });
  });
});
