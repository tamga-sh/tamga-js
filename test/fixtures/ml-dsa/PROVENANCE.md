# ML-DSA-87 conformance vectors

`ml_dsa_vectors.json`, `offline-proof-v3.json` and `response-signature.json` are
copied byte for byte from `tests/fixtures/` of the Tamga API repository (branch
`feat/p384-signing-migration`, commit `908f22c`, "make the licence and machine
file vectors carry the real resource attributes"). They are produced by that directory's
`generate_ml_dsa_vectors.py` with Python `cryptography` (an ML-DSA
implementation independent of both the server's aws-lc-rs and this SDK) and a
fixed, non-secret test key, and are shared by every SDK. Do not edit them here;
if the server regenerates them, re-copy all three together (each regeneration
changes every signature).

SHA-256 of the copies:

```
fd7c5a1e0ff9ea1d7cfc10beb2cd0f889ac24fc47f2c726fb175facce26cbb83  ml_dsa_vectors.json
03d97459cabaa3675f162d70a728503fb27d05a0848d9e51fcda1e1229c3b690  offline-proof-v3.json
25ad8d2570d81a893da4dafe5f101af51febc96fd1a1703fa19c029f10580ca3  response-signature.json
```

ML-DSA signing is randomised (hedged): the tests **verify** these signatures and
never compare a re-generated signature against a committed one. What is
deterministic is the signed bytes (payloads and signature bases).

The private key in the files is a throwaway vector key. This SDK uses it only to
mint extra negative cases (a re-signed message under another context) from the
same key.

Contents:

- `ml_dsa_vectors.json` (version 3) — the four context strings, the key (SPKI,
  PKCS#8 seed form, kid), a second public key, one plain and one encrypted
  licence file, one machine file, one offline proof, one signed validation, and
  `wrong_context`: the same kinds of input signed by the vector key over the
  right bytes but under another format's context (or none), every one of which a
  verifier must refuse. The licence and machine payloads carry every attribute
  the server's resources serialize (and no `account_id`, which those resources
  never carry), so both verify end to end. `../machine-file-ml-dsa/` adds
  server-encoded encrypted and expired machine files.
- `offline-proof-v3.json` — the `v3.` proof cases (valid, too old, issued in the
  future, other product, suspended licence, unknown key, payload swapped under a
  kept signature).
- `response-signature.json` (version 4) — the signed-validation cases in the
  `meta.signed` body envelope: valid with and without a request body, and the
  tampered, replayed, re-bound, skewed and downgraded failures.

Driven by `test/ml-dsa-vectors.spec.ts`, `test/offline-proof-v3.spec.ts`,
`test/response-signature.spec.ts` and, against the built output on Node, Deno
and Bun, `scripts/smoke.mjs`.
