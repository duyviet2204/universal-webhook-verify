import { base64ToBytes, hexToBytes, toBytes } from "./encoding.js";

/** Supported HMAC digest algorithms via Web Crypto API. */
export type HmacAlgorithm = "SHA-256" | "SHA-1" | "SHA-512";

const ED25519_PUBLIC_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "Web Crypto API (globalThis.crypto.subtle) is not available in this runtime.",
    );
  }
  return subtle;
}

/**
 * Returns an `ArrayBuffer`-backed `Uint8Array` view covering the exact byte range of `bytes`.
 * Copies only when `bytes` is backed by a `SharedArrayBuffer` or non-`ArrayBuffer` buffer.
 */
function toCryptoBuffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

/**
 * Compares two byte arrays in constant time using bitwise XOR accumulation.
 * Safely returns `false` when lengths differ without exiting early over `a`.
 */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  const lengthsMatch = a.length === b.length;
  const target = lengthsMatch ? b : a;
  let diff = lengthsMatch ? 0 : 1;

  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (target[i] ?? 0);
  }

  return diff === 0;
}

/**
 * Computes an HMAC digest using the standard Web Crypto API (`globalThis.crypto.subtle`).
 */
export async function hmacSign(
  algorithm: HmacAlgorithm,
  secret: string | Uint8Array,
  data: Uint8Array,
): Promise<Uint8Array> {
  const secretBytes = typeof secret === "string" ? toBytes(secret) : secret;
  if (secretBytes.byteLength === 0) {
    throw new Error("HMAC secret must not be empty.");
  }

  const subtle = getSubtleCrypto();
  const key = await subtle.importKey(
    "raw",
    toCryptoBuffer(secretBytes),
    { name: "HMAC", hash: { name: algorithm } },
    false,
    ["sign"],
  );
  const signature = await subtle.sign("HMAC", key, toCryptoBuffer(data));
  return new Uint8Array(signature);
}

/**
 * Verifies a hex-encoded HMAC signature in constant time.
 * Returns `false` if the secret is empty or `expectedHex` is malformed.
 */
export async function verifyHmacHex(
  algorithm: HmacAlgorithm,
  secret: string | Uint8Array,
  data: Uint8Array,
  expectedHex: string,
): Promise<boolean> {
  const expectedBytes = hexToBytes(expectedHex);
  if (expectedBytes === null) {
    return false;
  }

  const secretBytes = typeof secret === "string" ? toBytes(secret) : secret;
  if (secretBytes.byteLength === 0) {
    return false;
  }

  const actualBytes = await hmacSign(algorithm, secretBytes, data);
  return timingSafeEqual(actualBytes, expectedBytes);
}

/**
 * Verifies a Base64-encoded HMAC signature in constant time.
 * Returns `false` if the secret is empty or `expectedBase64` is malformed.
 */
export async function verifyHmacBase64(
  algorithm: HmacAlgorithm,
  secret: string | Uint8Array,
  data: Uint8Array,
  expectedBase64: string,
): Promise<boolean> {
  const expectedBytes = base64ToBytes(expectedBase64);
  if (expectedBytes === null) {
    return false;
  }

  const secretBytes = typeof secret === "string" ? toBytes(secret) : secret;
  if (secretBytes.byteLength === 0) {
    return false;
  }

  const actualBytes = await hmacSign(algorithm, secretBytes, data);
  return timingSafeEqual(actualBytes, expectedBytes);
}

/**
 * Verifies an Ed25519 signature using hex-encoded raw public key (32 bytes) and signature (64 bytes).
 * Gracefully returns `false` on malformed inputs, wrong lengths, or verification failure.
 */
export async function verifyEd25519(
  publicKeyHex: string,
  data: Uint8Array,
  signatureHex: string,
): Promise<boolean> {
  const pubKeyBytes = hexToBytes(publicKeyHex);
  if (
    pubKeyBytes === null ||
    pubKeyBytes.byteLength !== ED25519_PUBLIC_KEY_BYTES
  ) {
    return false;
  }

  const sigBytes = hexToBytes(signatureHex);
  if (sigBytes === null || sigBytes.byteLength !== ED25519_SIGNATURE_BYTES) {
    return false;
  }

  try {
    const subtle = getSubtleCrypto();
    const key = await subtle.importKey(
      "raw",
      toCryptoBuffer(pubKeyBytes),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await subtle.verify(
      "Ed25519",
      key,
      toCryptoBuffer(sigBytes),
      toCryptoBuffer(data),
    );
  } catch {
    return false;
  }
}
