#!/usr/bin/env node
/**
 * Cross-runtime smoke test — run against the built `dist/index.js` ESM
 * output on Node, Deno, and Bun (see `.github/workflows/ci.yml`'s
 * `smoke` job) to catch runtime-incompatible syntax or API usage that
 * Node-only vitest coverage would miss.
 *
 * No network calls. Two things are proven here:
 *
 * 1. The built ESM entrypoint loads and `TamgaClient`'s constructor
 *    validation runs.
 * 2. Offline ML-DSA-87 verification works on each runtime, against the API's
 *    conformance vectors in `test/fixtures/ml-dsa/`: the signing-key id, a
 *    licence file, a machine file, an offline proof and a signed validation
 *    response, each under its own FIPS 204 context, plus the wrong-context
 *    vectors that must fail. On Deno and Bun that path runs the
 *    `@noble/post-quantum` fallback (neither runtime's `node:crypto` imports an
 *    ML-DSA key); on Node it runs `node:crypto`. It also reaches `@noble/hashes`
 *    (SHA-384/512), WebCrypto (AES-GCM for the encrypted licence file) and the
 *    filesystem, which is exactly where the four runtimes diverge.
 * 3. `computeFingerprint` agrees with the shared cross-SDK vectors on each
 *    runtime. It is pure JavaScript over `TextEncoder` and `@noble/hashes`,
 *    which is precisely the kind of code that looks runtime-independent and
 *    is not: a runtime whose `TextEncoder` differed would produce a different
 *    fingerprint for the same machine, i.e. a second seat, and nothing else
 *    in this suite would notice.
 */

import { readFileSync } from "node:fs";

import {
  TamgaClient,
  SigningKeySet,
  effectiveHeartbeatWindowMs,
  heartbeatWindowMsFromMachine,
  signingKeyId,
  verifyAndDecryptLicenseFile,
  verifyLicenseFileWithKeySet,
  verifyMachineFileWithClaims,
  verifyMachineFileWithKeySet,
  verifyOfflineProofV3,
  computeFingerprint,
  canonicalFingerprintString,
  FingerprintError,
  NoUsableSourceError,
  detectFingerprint,
  detectFingerprintSync,
  MACHINE_HEARTBEAT_WINDOW_MS,
  ML_DSA_87_SPKI_LENGTH,
  mlDsa87Implementation,
} from "../dist/index.js";

const client = new TamgaClient({
  accountId: "acct_smoke",
  baseUrl: "https://api.tamga.sh",
  auth: { kind: "license", key: "lic-smoke" },
});

if (client.config.accountId !== "acct_smoke") {
  throw new Error("smoke test failed: TamgaClient did not retain its config");
}

try {
  // eslint-disable-next-line no-new -- constructing to observe the thrown validation error
  new TamgaClient({ accountId: "", baseUrl: "https://api.tamga.sh" });
  throw new Error("smoke test failed: expected TamgaClient to throw on empty accountId");
} catch (err) {
  if (!(err instanceof Error) || !err.message.includes("accountId")) {
    throw err;
  }
}

// ── Offline ML-DSA-87 verification, on the API's conformance vectors ────────

const VECTOR_DIR = new URL("../test/fixtures/ml-dsa/", import.meta.url);
const vectors = JSON.parse(readFileSync(new URL("ml_dsa_vectors.json", VECTOR_DIR), "utf8"));
const proofVectors = JSON.parse(readFileSync(new URL("offline-proof-v3.json", VECTOR_DIR), "utf8"));
const responseVectors = JSON.parse(readFileSync(new URL("response-signature.json", VECTOR_DIR), "utf8"));

const isNode = typeof Deno === "undefined" && globalThis.process?.versions?.bun === undefined;
const expectedImplementation = isNode ? "native" : "noble";
if (mlDsa87Implementation() !== expectedImplementation) {
  throw new Error(
    `smoke test failed: ML-DSA-87 runs on ${mlDsa87Implementation()}, expected ${expectedImplementation} on this runtime`,
  );
}

/** `atob` rather than `Buffer`: a global on all four target runtimes. */
function decodeBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

const publicKey = decodeBase64(vectors.key.public_key_spki_b64);
const otherPublicKey = decodeBase64(vectors.other_public_key_spki_b64);
if (publicKey.length !== ML_DSA_87_SPKI_LENGTH) {
  throw new Error(`smoke test failed: the vector key is ${publicKey.length} bytes, expected ${ML_DSA_87_SPKI_LENGTH}`);
}

// The kid rule: first 8 bytes of SHA-384 over the SPKI DER.
if (signingKeyId(vectors.key.public_key_spki_b64) !== vectors.key.kid) {
  throw new Error("smoke test failed: signingKeyId disagrees with the vector kid");
}

const NOW = 1_764_460_800 + 3_600;
const LICENCE_ID = "01936f3e-0000-7000-8000-00000000b001";

const MACHINE_ID = "01936f3e-0000-7000-8000-00000000e001";
const FINGERPRINT = vectors.machine_file.payload_json.match(/"fingerprint":"([0-9a-f]+)"/)[1];

async function expectFailure(label, kind, reason, run) {
  try {
    await run();
  } catch (err) {
    if (err?.kind === kind && (reason === undefined || err?.reason === reason)) return;
    throw new Error(`smoke test failed: ${label} failed with ${err?.kind}/${err?.reason}, expected ${kind}/${reason}`);
  }
  throw new Error(`smoke test failed: ${label} verified when it must not`);
}
const expectSignatureFailure = (label, run) => expectFailure(label, "crypto", "signature", run);

const licenceKey = vectors.licence_file.encrypted.license_key;
const machinePem = vectors.machine_file.certificate;
const keySet = SigningKeySet.fromPublicKeys([vectors.other_public_key_spki_b64, vectors.key.public_key_spki_b64]);
if (keySet.size !== 2 || !keySet.has(vectors.key.kid)) {
  throw new Error("smoke test failed: the key set did not index the vector key under its kid");
}

for (const [label, pem, key] of [
  ["plain licence file", vectors.licence_file.plain.certificate, undefined],
  ["encrypted licence file", vectors.licence_file.encrypted.certificate, licenceKey],
]) {
  const license = await verifyAndDecryptLicenseFile(pem, publicKey, key, NOW);
  if (license.id !== LICENCE_ID) {
    throw new Error(`smoke test failed: the ${label} verified but named licence ${license.id}`);
  }
  const viaKeySet = await verifyLicenseFileWithKeySet(pem, keySet, key, NOW);
  if (viaKeySet.license.id !== LICENCE_ID) {
    throw new Error(`smoke test failed: the ${label} did not verify through a key set`);
  }
}
// The machine-file vector carries the full resource, so it verifies end to end:
// signature, signed ids, the caller's fingerprint and the signed expiry.
const verifiedMachine = await verifyMachineFileWithClaims(
  machinePem,
  publicKey,
  { licenseKey: "unused", fingerprint: FINGERPRINT },
  NOW,
  { expectedLicenseId: LICENCE_ID, requireExpiry: true },
);
if (verifiedMachine.machine.id !== MACHINE_ID || verifiedMachine.claims.kid !== vectors.key.kid) {
  throw new Error("smoke test failed: the machine-file vector verified but named another machine or key");
}
const machineViaKeySet = await verifyMachineFileWithKeySet(machinePem, keySet, undefined, NOW);
if (machineViaKeySet.machine.id !== MACHINE_ID) {
  throw new Error("smoke test failed: the machine-file vector did not verify through a key set");
}
await expectFailure("machine file on another machine", "fingerprint-mismatch", undefined, () =>
  verifyMachineFileWithClaims(machinePem, publicKey, { licenseKey: "unused", fingerprint: "another-machine" }, NOW),
);
await expectSignatureFailure("machine file under the wrong key", () =>
  verifyMachineFileWithClaims(machinePem, otherPublicKey, undefined, NOW),
);

// Every format is signed under its own FIPS 204 context: a genuine signature
// under another format's context (or none) must not verify.
const wrong = vectors.wrong_context;
await expectSignatureFailure("machine file signed as a licence file", () =>
  verifyMachineFileWithClaims(wrong.machine_file_signed_as_licence_file, publicKey, undefined, NOW),
);
await expectSignatureFailure("machine file signed with an empty context", () =>
  verifyMachineFileWithClaims(wrong.machine_file_signed_with_empty_context, publicKey, undefined, NOW),
);
await expectSignatureFailure("licence file signed as a machine file", () =>
  verifyAndDecryptLicenseFile(wrong.licence_file_signed_as_machine_file, publicKey, undefined, NOW),
);
// The caller's expected kind picks the context: a genuine file of the other
// kind is refused on its label.
await expectFailure("a machine file given to the licence-file verifier", "malformed-pem", undefined, () =>
  verifyAndDecryptLicenseFile(machinePem, publicKey, undefined, NOW),
);
await expectFailure("a licence file given to the machine-file verifier", "malformed-pem", undefined, () =>
  verifyMachineFileWithClaims(vectors.licence_file.plain.certificate, publicKey, undefined, NOW),
);

// A key set that predates a rotation is a signature failure naming the set's
// kids; the unverified file is never opened to say more.
const staleSet = SigningKeySet.fromPublicKeys([vectors.other_public_key_spki_b64]);
try {
  await verifyMachineFileWithKeySet(
    machinePem,
    staleSet,
    undefined,
    NOW,
  );
  throw new Error("smoke test failed: a stale key set verified the vector machine file");
} catch (err) {
  if (err?.kind !== "crypto" || err.reason !== "signature" || !err.message.includes(staleSet.keyIds[0])) throw err;
}

// The offline proof: the valid vector verifies; a tampered one and the
// wrong-context ones do not.
const proofKeySet = SigningKeySet.fromPublicKeys([vectors.key.public_key_spki_b64]);
const validProof = proofVectors.cases.find((c) => c.name === "valid");
if (validProof === undefined) {
  throw new Error("smoke test failed: no valid offline-proof vector found");
}
const proofExpectations = {
  accountId: proofVectors.expected.account_id,
  machineId: proofVectors.expected.machine_id,
  fingerprint: proofVectors.expected.fingerprint,
  licenseId: proofVectors.expected.license_id,
  productId: proofVectors.expected.product_id,
  dataset: proofVectors.expected.dataset,
  maxAge: 86_400,
  now: NOW,
};
const verifiedProof = verifyOfflineProofV3(validProof.proof, proofKeySet, proofExpectations);
if (verifiedProof.payload.kid !== vectors.key.kid) {
  throw new Error("smoke test failed: the vector offline proof verified but named another key");
}
const [, proofPayloadSegment, proofSignatureSegment] = validProof.proof.split(".");
const flipped = proofSignatureSegment.slice(0, -2) + (proofSignatureSegment.endsWith("AA") ? "BB" : "AA");
const badProofs = [`v3.${proofPayloadSegment}.${flipped}`, ...Object.values(wrong.offline_proofs)];
for (const proof of badProofs) {
  let code;
  try {
    verifyOfflineProofV3(proof, proofKeySet, { ...proofExpectations, maxAge: "unlimited" });
  } catch (err) {
    code = err?.code;
  }
  if (code !== "SIGNATURE_INVALID") {
    throw new Error(`smoke test failed: a bad offline proof was answered with ${code}, expected SIGNATURE_INVALID`);
  }
}

// A signed validation response, through the client with a stubbed fetch: the
// envelope verifies and the decoded inner body comes back; the same reply
// signed under the offline-proof context is refused.
async function validateWith(testCase) {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(testCase.response.envelope, { status: testCase.response.status });
  try {
    const nonce = /nonce="([^"]+)"/.exec(testCase.request.headers["Tamga-Accept-Signature"])[1];
    const signedClient = new TamgaClient({
      accountId: "01936f3e-0000-7000-8000-00000000a001",
      baseUrl: "https://api.tamga.sh",
      responseSigning: {
        keySet: SigningKeySet.fromPublicKeys([responseVectors.public_key_b64]),
        require: true,
        generateNonce: () => nonce,
      },
    });
    const body = JSON.parse(testCase.request.body);
    return await signedClient.validateByKey(body.key, { scope: body.scope });
  } finally {
    globalThis.fetch = realFetch;
  }
}
const signedValid = responseVectors.cases.find((c) => c.name === "valid_validate_key_with_body");
const signedResult = await validateWith(signedValid);
if (signedResult.meta.valid !== true || signedResult.license?.id !== LICENCE_ID) {
  throw new Error("smoke test failed: the signed validation vector did not return its verified body");
}
for (const testCase of [
  ...vectors.wrong_context.validation_responses,
  responseVectors.cases.find((c) => c.name === "tampered_body_valid_flipped"),
]) {
  let code;
  try {
    await validateWith(testCase);
  } catch (err) {
    code = err?.code;
  }
  if (code !== "RESPONSE_SIGNATURE_INVALID") {
    throw new Error(`smoke test failed: response vector ${testCase.name} was answered with ${code}`);
  }
}

// ── The heartbeat-window helpers, on every runtime ──────────────────────────
//
// Pure functions with no I/O, so a unit test proves the logic — what this
// proves is that they are actually reachable from the built ESM entrypoint on
// Deno and Bun, which a Node-only vitest run cannot show. A missing re-export
// would otherwise surface as a downstream `undefined is not a function`.

if (effectiveHeartbeatWindowMs({ id: "p", type: "policies", attributes: { heartbeat_duration: 60 } }) !== 60_000) {
  throw new Error("smoke test failed: effectiveHeartbeatWindowMs did not read the policy window");
}
if (effectiveHeartbeatWindowMs({ id: "p", type: "policies", attributes: { heartbeat_duration: null } }) !== MACHINE_HEARTBEAT_WINDOW_MS) {
  throw new Error("smoke test failed: effectiveHeartbeatWindowMs did not fall back to 600s");
}

const windowMs = heartbeatWindowMsFromMachine({
  id: "m",
  type: "machines",
  attributes: {
    last_heartbeat_at: "2026-08-21T00:00:00.000Z",
    next_heartbeat_at: "2026-08-21T00:01:00.000Z",
  },
});
if (windowMs !== 60_000) {
  throw new Error(`smoke test failed: heartbeatWindowMsFromMachine returned ${windowMs}, expected 60000`);
}

// Fingerprint canonicalisation, checked against the same shared vectors the
// vitest suite uses — read from the fixture rather than restated, so the two
// cannot drift apart. Order-independence and the ASCII-whitespace trim are the
// two that a `TextEncoder` or string difference would break first.
const fingerprintVectors = JSON.parse(
  readFileSync(new URL("../test/fixtures/fingerprint/fingerprint.json", import.meta.url), "utf-8"),
);

// The fixture must decode as UTF-8 on every runtime before any digest is
// compared. A sibling port shipped green locally and failed on Windows only,
// because its read used the platform locale codec and the `é` in
// `non_ascii_value` became mojibake — one SDK disagreeing with itself across two
// operating systems. Every other vector is pure ASCII and would look green
// through a mis-decoding reader, so this is the only load-bearing check, and it
// runs here rather than only under vitest precisely because Deno and Bun are
// where a decoding difference would actually show up.
const nonAscii = fingerprintVectors.vectors.find((v) => v.name === "non_ascii_value");
const nonAsciiValue = nonAscii?.components[0][1];
if (nonAsciiValue !== "caf\u00e9" || nonAsciiValue.length !== 4) {
  throw new Error(
    `smoke test failed: fixture did not decode as UTF-8 — non_ascii_value read as ${JSON.stringify(nonAsciiValue)}`,
  );
}

for (const vector of fingerprintVectors.vectors) {
  const components = vector.components.map(([label, value]) => ({ label, value }));
  const actual = computeFingerprint(components);
  if (actual !== vector.fingerprint) {
    throw new Error(
      `smoke test failed: fingerprint vector ${vector.name} produced ${actual}, expected ${vector.fingerprint}`,
    );
  }
}
if (
  !canonicalFingerprintString([{ label: "machine-id", value: "abc123" }]).startsWith(
    "tamga-fingerprint-v1",
  )
) {
  throw new Error("smoke test failed: canonical string lost its domain separator");
}
// ...and a rejection must still be a rejection once bundled: a build that
// tree-shook the validation away would pass every positive vector above.
let rejected = false;
try {
  computeFingerprint([]);
} catch (error) {
  rejected = error instanceof FingerprintError;
}
if (!rejected) {
  throw new Error("smoke test failed: an empty component list was not rejected");
}

// Hardware detection is Node-only: on Deno and Bun it must report that there is nothing
// to try (an empty attempts list carrying not-on-this-platform), not crash and not read.
// On Node this is covered by the `hardware` CI job instead.
if (typeof Deno !== "undefined" || globalThis.process?.versions?.bun !== undefined) {
  const namespace = "123e4567-e89b-42d3-a456-426614174000";
  for (const run of [() => detectFingerprint(namespace), async () => detectFingerprintSync(namespace)]) {
    let error;
    try {
      await run();
    } catch (caught) {
      error = caught;
    }
    if (
      !(error instanceof NoUsableSourceError) ||
      error.attempts.length !== 0 ||
      error.reason !== "not-on-this-platform"
    ) {
      throw new Error("smoke test failed: detection on Deno/Bun must be an empty not-on-this-platform error");
    }
  }
}

// `dispose()` on a client with no timers must be a no-op, not a throw — a
// teardown path calls it unconditionally.
client.dispose();

// Not linted by `pnpm lint` (scoped to src/test — see eslint.config.js);
// console output is fine here, this is a script, not library code.
console.log(
  `smoke: dist/index.js loaded, TamgaClient constructed, constructor validation ran, heartbeat-window helpers resolved, ML-DSA-87 (${mlDsa87Implementation()}) licence-file, machine-file, key-set, offline-proof, signed-response and wrong-context vectors checked, and ${fingerprintVectors.vectors.length} fingerprint vectors matched OK`,
);
