# ML-DSA-87 conformance vectors

`ml_dsa_vectors.json`, `offline-proof-v3.json` and `response-signature.json` are
copied byte for byte from `tests/fixtures/` of the Tamga API repository (branch
`feat/p384-signing-migration`, on top of commit `ac015d9`, "sign every format
under its own FIPS 204 context string"). They were copied from that checkout's
working tree, which adds the `wrong_context.offline_proofs` and
`wrong_context.validation_responses` sets to the committed generator; re-copy
once that change is committed. They are produced by that directory's
`generate_ml_dsa_vectors.py` with Python `cryptography` (an ML-DSA
implementation independent of both the server's aws-lc-rs and this SDK) and a
fixed, non-secret test key, and are shared by every SDK. Do not edit them here;
if the server regenerates them, re-copy all three together (each regeneration
changes every signature).

SHA-256 of the copies:

```
b4b46b4d206e23ad61e15ef79c1b1b604f83b3051cc119125e5777a20149ea36  ml_dsa_vectors.json
bc4e729ff7d765f89aa4aea0811d02b5a98c178f9ca26f7ab606257a2eb86f41  offline-proof-v3.json
8cb30147a697fa7066aa45790d377c8386fdb2405ea1eff9a43c03c3820bfcb2  response-signature.json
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
  verifier must refuse. The licence payloads are complete enough to verify end
  to end; the machine payload carries no `policy_id`, so this SDK's machine
  verifier passes the signature and stops at that check (the full machine-file
  pipeline is covered by `../machine-file-ml-dsa/`).
- `offline-proof-v3.json` — the `v3.` proof cases (valid, too old, issued in the
  future, other product, suspended licence, unknown key, payload swapped under a
  kept signature).
- `response-signature.json` (version 4) — the signed-validation cases in the
  `meta.signed` body envelope: valid with and without a request body, and the
  tampered, replayed, re-bound, skewed and downgraded failures.

Driven by `test/ml-dsa-vectors.spec.ts`, `test/offline-proof-v3.spec.ts`,
`test/response-signature.spec.ts` and, against the built output on Node, Deno
and Bun, `scripts/smoke.mjs`.
