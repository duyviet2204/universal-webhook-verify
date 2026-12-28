import type {
  HeaderInput,
  ProviderAdapter,
  RawPayload,
  VerifyFailureReason,
  VerifyOptions,
  VerifyResult,
} from "./core/types.js";
import {
  type BuiltInProvider,
  discordProvider,
  getProvider,
  githubProvider,
  registerProvider,
  shopifyProvider,
  slackProvider,
  stripeProvider,
} from "./providers/index.js";

/**
 * Verifies an incoming webhook signature using a built-in or registered custom provider.
 * Never throws for invalid webhooks; always returns a structured `VerifyResult`.
 */
export async function verifyWebhook(
  provider: BuiltInProvider | (string & {}),
  options: VerifyOptions,
): Promise<VerifyResult> {
  const adapter = getProvider(provider);
  if (!adapter) {
    return {
      ok: false,
      provider,
      reason: "UNKNOWN_PROVIDER",
      message: `Unknown webhook provider "${provider}". Register it with registerProvider() first.`,
    };
  }
  return adapter.verify(options);
}

export {
  discordProvider,
  githubProvider,
  registerProvider,
  shopifyProvider,
  slackProvider,
  stripeProvider,
};

export type {
  BuiltInProvider,
  HeaderInput,
  ProviderAdapter,
  RawPayload,
  VerifyFailureReason,
  VerifyOptions,
  VerifyResult,
};
