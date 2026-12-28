## Summary

<!-- Describe what this PR adds or changes. -->

## Related Issue / Documentation

- Fixes / Relates to: #
- Official webhook verification docs (required for provider adapters):

## Checklist

- [ ] **Zero runtime dependencies**: `dependencies` in `package.json` remains `{}` and `src/` uses only standard Web APIs (no `node:crypto`, `Buffer`, or Node-only imports).
- [ ] **Raw payload security**: Signatures are verified strictly against raw payload bytes (`string | Uint8Array | ArrayBuffer`) without parsing JSON beforehand.
- [ ] **Constant-time comparison**: Digest comparisons use `timingSafeEqual` / Web Crypto `verify` (never `===`).
- [ ] **Structured results**: Invalid webhooks return `{ ok: false, provider, reason, message }` and never throw uncaught errors.
- [ ] **Deterministic tests**: Unit tests cover valid `string`/`Uint8Array` payloads, tampered bodies, wrong/empty secrets, missing/malformed headers, replay windows (with injectable `now`), and case-insensitive headers.
- [ ] **Quality gates**: `npm run check` (`typecheck`, `test`, and `build`) passes cleanly.
