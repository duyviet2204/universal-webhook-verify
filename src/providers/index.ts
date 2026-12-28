import type { ProviderAdapter } from "../core/types.js";
import { discordProvider } from "./discord.js";
import { githubProvider } from "./github.js";
import { shopifyProvider } from "./shopify.js";
import { slackProvider } from "./slack.js";
import { stripeProvider } from "./stripe.js";

/** Names of all built-in webhook provider adapters shipped with v0.1.0. */
export type BuiltInProvider =
  | "stripe"
  | "github"
  | "slack"
  | "shopify"
  | "discord";

let registry: Map<string, ProviderAdapter> | undefined;

function getRegistry(): Map<string, ProviderAdapter> {
  if (!registry) {
    registry = new Map<string, ProviderAdapter>([
      [stripeProvider.name, stripeProvider],
      [githubProvider.name, githubProvider],
      [slackProvider.name, slackProvider],
      [shopifyProvider.name, shopifyProvider],
      [discordProvider.name, discordProvider],
    ]);
  }
  return registry;
}

/**
 * Looks up a registered provider adapter by name (case-insensitive).
 */
export function getProvider(name: string): ProviderAdapter | undefined {
  return getRegistry().get(name.trim().toLowerCase());
}

/**
 * Registers a custom (or replacement) webhook provider adapter at runtime.
 */
export function registerProvider(adapter: ProviderAdapter): void {
  const key = adapter.name.trim().toLowerCase();
  if (key.length === 0) {
    throw new Error("Provider adapter name must be a non-empty string.");
  }
  getRegistry().set(key, adapter);
}

export {
  discordProvider,
  githubProvider,
  shopifyProvider,
  slackProvider,
  stripeProvider,
};
