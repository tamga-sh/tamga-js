---
"@tamga/sdk": minor
---

Node floor, dependency majors and required machine ids.

**Node.js ≥22.12 is now required** (`engines.node`; was ≥18). Node 18 and 20 are
end of life, and the fix for the open advisories on the test tooling (vitest ≥4.1.11
→ tinypool ≥2.1.2, vite 7.3.x) needs Node ≥20.19 / ≥22.12. CI now tests Node 22.12
(the floor), 24 and 26. Deno, Bun and browsers are unaffected.

**`@noble/curves` and `@noble/hashes` 2.x** (ESM-only; loaded from the CJS build
through `require(esm)`, hence 22.12). The ECDSA P-256 verify passes `prehash: false`,
`lowS: false` and `format: "der"` explicitly, so signatures the server emits with a
high `s` are still accepted. Every shared vector (response-signature 11/11,
offline-proof-v2 7/7) and the 12 server-minted machine files still verify.

**Behaviour change: `license_id` and `policy_id` are required on every verified
`.mach`**, at every verify entry point (`verifyAndDecryptMachineFile`,
`verifyMachineFileWithClaims`, `verifyMachineFileWithKeySet`,
`verifyLicenseAndMachine`). An absent id is a payload error (`invalid-json`), never
a pass. The server signs them since 2026-09-06 (tamga-api 748edba), so a machine
file issued earlier is now refused: check it out again.

Dev tooling: vitest 4, `@vitest/coverage-v8` 4 and tsup 9; the `pnpm.overrides` that
patched transitive packages are gone. `pnpm audit` reports no known vulnerabilities.
