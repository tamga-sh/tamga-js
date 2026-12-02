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
 * 2. Offline machine-file verification actually works on each runtime,
 *    against the server-produced certificates in
 *    `test/fixtures/machine-file-v2/`. That path reaches WebCrypto
 *    (AES-GCM, RSA import/verify), `@noble/curves` (Ed25519, P-256) and
 *    the filesystem, which is exactly where the four runtimes diverge —
 *    and the RSA fixtures are the largest files in the set, so a runtime
 *    that reads them short fails here rather than in production.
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
  verifyMachineFileWithClaims,
  verifyMachineFileWithKeySet,
  computeFingerprint,
  canonicalFingerprintString,
  FingerprintError,
  NoUsableSourceError,
  detectFingerprint,
  detectFingerprintSync,
  MACHINE_HEARTBEAT_WINDOW_MS,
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

// ── Offline machine-file verification, on real server-produced fixtures ──────

const FIXTURE_DIR = new URL("../test/fixtures/machine-file-v2/", import.meta.url);

/** `atob` rather than `Buffer`: a global on all four target runtimes. */
function decodeBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

const SCHEME_BY_MANIFEST_NAME = {
  Ed25519Sign: "ED25519_SIGN",
  EcdsaP256Sign: "ECDSA_P256_SIGN",
  Rsa2048Pkcs1Sign: "RSA_2048_PKCS1_SIGN",
  Rsa2048Pkcs1PssSign: "RSA_2048_PKCS1_PSS_SIGN",
};

const manifest = JSON.parse(readFileSync(new URL("manifest.json", FIXTURE_DIR), "utf8"));
const fixtureNames = Object.keys(manifest);
if (fixtureNames.length < 12) {
  throw new Error(
    `smoke test failed: expected at least 12 machine-file fixtures, read ${fixtureNames.length}`,
  );
}

for (const name of fixtureNames) {
  const entry = manifest[name];
  const pem = readFileSync(new URL(entry.file, FIXTURE_DIR), "utf8");
  if (!pem.trimEnd().endsWith("-----END MACHINE FILE-----")) {
    throw new Error(`smoke test failed: ${entry.file} was read short or truncated`);
  }

  const scheme = SCHEME_BY_MANIFEST_NAME[entry.scheme];
  if (scheme === undefined) {
    throw new Error(`smoke test failed: unknown manifest scheme ${entry.scheme}`);
  }
  const publicKey = decodeBase64(entry.public_key_b64);
  const keyMaterial =
    entry.license_key === null
      ? undefined
      : { licenseKey: entry.license_key, fingerprint: entry.fingerprint };

  // Evaluated at the file's own issue time (`iat` = 2026-12-01T00:00:00Z) —
  // never the wall clock, since `exp` is `iat ± 3600`.
  const ISSUED_AT = 1_796_083_200;
  let expired = false;
  let verified;
  try {
    verified = await verifyMachineFileWithClaims(pem, scheme, publicKey, keyMaterial, ISSUED_AT);
  } catch (err) {
    // An expired fixture still hands its verified contents to the caller.
    if (err?.kind !== "expired") throw err;
    expired = true;
    verified = err.result;
  }
  if (expired !== entry.expired) {
    throw new Error(
      `smoke test failed: ${name} expiry verdict was ${expired}, manifest says ${entry.expired}`,
    );
  }
  const attributes = verified?.machine?.attributes;
  if (
    verified?.claims?.kid !== entry.kid ||
    verified.machine.id !== entry.machine_id ||
    attributes?.fingerprint !== entry.fingerprint ||
    attributes?.license_id !== entry.license_id ||
    attributes?.policy_id !== entry.policy_id
  ) {
    throw new Error(`smoke test failed: ${name} did not yield the machine the manifest records`);
  }

  // A corrupted public key must still fail as a signature failure.
  const wrongKey = publicKey.slice();
  wrongKey[wrongKey.length - 1] ^= 0xff;
  try {
    await verifyMachineFileWithClaims(pem, scheme, wrongKey, keyMaterial, ISSUED_AT);
    throw new Error(`smoke test failed: ${name} verified against a corrupted public key`);
  } catch (err) {
    if (err?.kind !== "crypto" || err?.reason !== "signature") throw err;
  }
}

// ── Signing-key rotation, on real server-produced fixtures ──────────────────
//
// The `kid` rule checked against the server's own certificates on every
// runtime: hashing the manifest's base64 public-key STRING must reproduce the
// kid the server stamped into the signed payload. This is the one assertion
// that catches a runtime whose SHA-256 or text encoding differs, and it is
// checked against values this SDK did not produce.

// The server stamps the kid of the account's Ed25519 key into every file, so
// it is the hash of the signing key only for the Ed25519 fixtures.
for (const name of fixtureNames) {
  const entry = manifest[name];
  if (entry.scheme !== "Ed25519Sign") continue;
  const computed = signingKeyId(entry.public_key_b64);
  if (computed !== entry.kid) {
    throw new Error(
      `smoke test failed: ${name} computed kid ${computed}, server stamped ${entry.kid}`,
    );
  }
}

// A rotation, end to end, against a server-minted Ed25519 file: the key set
// holds a newer key first and the file's own (older) key second, and the file
// must still verify — selecting by kid rather than by position or by trying
// each in turn.
const ED25519_FIXTURES = fixtureNames.filter((name) => manifest[name].scheme === "Ed25519Sign");
if (ED25519_FIXTURES.length === 0) {
  throw new Error("smoke test failed: no Ed25519 machine-file fixture to verify through a key set");
}

// 32 zero bytes — a well-formed Ed25519 key encoding standing in for the
// account's post-rotation key. It signs nothing here.
const ROTATED_IN_KEY_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

for (const name of ED25519_FIXTURES) {
  const entry = manifest[name];
  const pem = readFileSync(new URL(entry.file, FIXTURE_DIR), "utf8");
  const keyMaterial =
    entry.license_key === null
      ? undefined
      : { licenseKey: entry.license_key, fingerprint: entry.fingerprint };

  const keySet = SigningKeySet.fromPublicKeys([ROTATED_IN_KEY_B64, entry.public_key_b64]);
  if (keySet.size !== 2 || !keySet.has(entry.kid)) {
    throw new Error(`smoke test failed: key set did not index ${name} under ${entry.kid}`);
  }

  let verified;
  try {
    verified = await verifyMachineFileWithKeySet(pem, keySet, keyMaterial, 1_796_083_200);
  } catch (err) {
    // An expired fixture still hands its verified contents to the caller.
    if (err?.kind !== "expired" || !entry.expired) throw err;
    verified = err.result;
  }
  if (verified?.claims?.kid !== entry.kid || verified.machine.attributes.license_id !== entry.license_id) {
    throw new Error(
      `smoke test failed: ${name} verified through a key set but reported kid ${verified?.claims?.kid}`,
    );
  }

  // ...and a set that predates the rotation must fail distinguishably rather
  // than reporting the file as forged.
  const staleSet = SigningKeySet.fromPublicKeys([ROTATED_IN_KEY_B64]);
  let staleKind;
  try {
    await verifyMachineFileWithKeySet(pem, staleSet, keyMaterial, 0);
  } catch (err) {
    staleKind = err?.kind;
  }
  if (staleKind !== "unknown-key-id") {
    throw new Error(
      `smoke test failed: a stale key set reported "${staleKind}", expected "unknown-key-id"`,
    );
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
  `smoke: dist/index.js loaded, TamgaClient constructed, constructor validation ran, heartbeat-window helpers resolved, ${fixtureNames.length} server-produced machine files verified, their kids recomputed, ${ED25519_FIXTURES.length} verified through a rotated signing-key set, and ${fingerprintVectors.vectors.length} fingerprint vectors matched OK`,
);
