import type { RawPayload } from "./types.js";

const textEncoder = new TextEncoder();

const BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

const BASE64_CHUNK_SIZE = 0x2000;

/**
 * Converts a raw webhook payload (`string`, `Uint8Array`, or `ArrayBuffer`) into bytes.
 */
export function toBytes(payload: RawPayload): Uint8Array {
  if (typeof payload === "string") {
    return textEncoder.encode(payload);
  }
  if (payload instanceof Uint8Array) {
    return payload;
  }
  return new Uint8Array(payload);
}

/**
 * Concatenates multiple byte slices into a single `Uint8Array`.
 */
export function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
  let totalLength = 0;
  for (const chunk of chunks) {
    totalLength += chunk.byteLength;
  }

  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

/**
 * Encodes bytes as a lowercase hexadecimal string.
 */
export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

function hexCharToNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) {
    return code - 0x30;
  }
  if (code >= 0x61 && code <= 0x66) {
    return code - 0x61 + 10;
  }
  if (code >= 0x41 && code <= 0x46) {
    return code - 0x41 + 10;
  }
  return -1;
}

/**
 * Decodes a hexadecimal string into bytes.
 * Returns `null` if the input has an odd length or contains non-hex characters.
 */
export function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0) {
    return null;
  }

  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    const hi = hexCharToNibble(hex.charCodeAt(i * 2));
    const lo = hexCharToNibble(hex.charCodeAt(i * 2 + 1));
    if (hi === -1 || lo === -1) {
      return null;
    }
    bytes[i] = (hi << 4) | lo;
  }
  return bytes;
}

/**
 * Encodes bytes as a standard RFC 4648 Base64 string using Web standard `btoa`.
 */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK_SIZE) {
    const chunk = bytes.subarray(i, i + BASE64_CHUNK_SIZE);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

/**
 * Decodes a strict, canonical standard Base64 string into bytes using Web standard `atob`.
 * Returns `null` on invalid characters, whitespace, invalid padding, or non-canonical trailing bits.
 */
export function base64ToBytes(base64: string): Uint8Array | null {
  if (!BASE64_PATTERN.test(base64)) {
    return null;
  }

  try {
    const binary = atob(base64);
    if (btoa(binary) !== base64) {
      return null;
    }

    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}
