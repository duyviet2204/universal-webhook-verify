# AGENTS.md — Workspace Rules

## Project Identity
- Package name: `universal-webhook-verify`
- Goal: Zero-dependency, cross-runtime TypeScript library to verify webhook signatures and prevent replay attacks using a unified API and plugin-style provider adapters.
- Language: All code, comments, JSDoc, tests, commit messages, and documentation MUST be in English.

## Hard Constraints
1. **Zero Runtime Dependencies**: `dependencies` in `package.json` MUST remain empty (`{}`). Use only standard Web APIs (`globalThis.crypto.subtle`, `TextEncoder`, `Headers`, `Uint8Array`). NEVER import `node:crypto` or any Node-only module inside `src/`.
2. **Security First**:
   - Always verify signatures against the **raw payload** (`string | Uint8Array | ArrayBuffer`). Never parse JSON before verifying.
   - Always use constant-time comparison (`timingSafeEqual`) for signature checks. Never use `===` to compare digests.
   - Never throw uncaught errors for invalid webhooks; return a structured `VerifyResult` object (`{ ok: false, reason, message }`).
3. **Strict TypeScript**: Enable `"strict": true`, `"noUncheckedIndexedAccess": true`, and `"exactOptionalPropertyTypes": true`. No `any` types.
4. **Small, Modular Adapters**: Each provider lives in `src/providers/<name>.ts` (~30–70 lines) with its own dedicated test file `tests/providers/<name>.test.ts`.
5. **Deterministic Tests**: Never depend on real wall-clock time (`Date.now()`) without allowing an injectable `now` parameter so timestamp/replay tests never flake.

## Workflow Rules
- Before modifying existing files, read them first.
- Do not touch unrelated files or refactor working code outside the current phase.
- After every phase, run `npm run typecheck && npm run test && npm run build` and fix all errors before finishing.