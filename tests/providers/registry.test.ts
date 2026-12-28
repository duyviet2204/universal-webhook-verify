import { describe, expect, it } from "vitest";
import { hmacSign } from "../../src/core/crypto.js";
import { bytesToHex, toBytes } from "../../src/core/encoding.js";
import {
  type ProviderAdapter,
  registerProvider,
  verifyWebhook,
} from "../../src/index.js";

describe("provider registry and verifyWebhook", () => {
  it("returns UNKNOWN_PROVIDER for unregistered providers", async () => {
    const result = await verifyWebhook("nonexistent-provider", {
      payload: "{}",
      headers: {},
      secret: "secret",
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.provider).toBe("nonexistent-provider");
      expect(result.reason).toBe("UNKNOWN_PROVIDER");
    }
  });

  it("matches built-in provider names case-insensitively", async () => {
    const payload = '{"event":"ping"}';
    const secret = "my_secret";
    const digest = bytesToHex(
      await hmacSign("SHA-256", secret, toBytes(payload)),
    );

    const result = await verifyWebhook("GitHub", {
      payload,
      headers: { "x-hub-signature-256": `sha256=${digest}` },
      secret,
    });

    expect(result).toEqual({ ok: true, provider: "github" });
  });

  it("allows registering and invoking custom provider adapters at runtime", async () => {
    const customAdapter: ProviderAdapter = {
      name: "acme-custom",
      async verify(options) {
        if (options.secret === "expected") {
          return { ok: true, provider: "acme-custom" };
        }
        return {
          ok: false,
          provider: "acme-custom",
          reason: "INVALID_SIGNATURE",
          message: "Custom check failed.",
        };
      },
    };

    registerProvider(customAdapter);

    const okResult = await verifyWebhook("acme-custom", {
      payload: "{}",
      headers: {},
      secret: "expected",
    });
    expect(okResult).toEqual({ ok: true, provider: "acme-custom" });

    const failResult = await verifyWebhook("ACME-CUSTOM", {
      payload: "{}",
      headers: {},
      secret: "other",
    });
    expect(failResult.ok).toBe(false);
    if (!failResult.ok) {
      expect(failResult.reason).toBe("INVALID_SIGNATURE");
    }
  });

  it("throws when registering a provider with an empty name", () => {
    expect(() =>
      registerProvider({
        name: "   ",
        async verify() {
          return { ok: true, provider: "" };
        },
      }),
    ).toThrow();
  });
});
