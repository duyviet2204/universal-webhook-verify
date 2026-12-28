/**
 * Raw webhook request payload before any JSON parsing or transformation.
 */
export type RawPayload = string | Uint8Array | ArrayBuffer;

/**
 * Supported HTTP header representations across Fetch/Web and Node.js runtimes.
 */
export type HeaderInput =
  | Headers
  | Record<string, string | string[] | undefined>;

/**
 * Machine-readable reason codes returned when webhook verification fails.
 */
export type VerifyFailureReason =
  | "UNKNOWN_PROVIDER"
  | "MISSING_HEADER"
  | "INVALID_HEADER_FORMAT"
  | "EXPIRED_TIMESTAMP"
  | "FUTURE_TIMESTAMP"
  | "INVALID_SIGNATURE"
  | "INVALID_SECRET";

/**
 * Options passed to webhook verification functions and provider adapters.
 */
export interface VerifyOptions {
  /** Raw request payload as received over the wire. */
  payload: RawPayload;
  /** Request headers as a Fetch `Headers` instance or a plain key-value object. */
  headers: HeaderInput;
  /** Provider signing secret or hex-encoded public key (e.g., Ed25519). */
  secret: string;
  /** Max allowed age/drift in seconds for timestamped providers. Default: 300. Set 0 to disable. */
  toleranceSeconds?: number;
  /** Optional current Unix timestamp in seconds (for deterministic testing). */
  now?: number;
}

/**
 * Structured outcome of webhook signature verification.
 */
export type VerifyResult =
  | {
      ok: true;
      provider: string;
      timestamp?: number;
    }
  | {
      ok: false;
      provider: string;
      reason: VerifyFailureReason;
      message: string;
    };

/**
 * Plugin interface implemented by built-in and custom webhook providers.
 */
export interface ProviderAdapter {
  readonly name: string;
  verify(options: VerifyOptions): Promise<VerifyResult>;
}
