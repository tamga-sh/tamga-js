/**
 * Loader for the server-produced machine-file fixtures in
 * `test/fixtures/machine-file-ml-dsa/`.
 *
 * ⚠️ Nothing here builds a certificate. Every byte under test comes from the
 * Tamga API's own `encode_machine_file` — see that directory's
 * `PROVENANCE.md` for why a self-generated fixture is worse than no fixture
 * on this code path.
 *
 * Reading is deliberately `node:fs` + `new URL(..., import.meta.url)`: that
 * pair resolves and reads identically on Node, Deno (`--allow-read`) and Bun.
 */

import { hkdfSync, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";

const FIXTURE_DIR = new URL("../fixtures/machine-file-ml-dsa/", import.meta.url);
const HEADER = "-----BEGIN MACHINE FILE-----";
const FOOTER = "-----END MACHINE FILE-----";

/** One `manifest.json` entry, as the server's generator writes it. */
export interface MachineFixtureEntry {
  file: string;
  alg: string;
  encrypted: boolean;
  enc_is_dot_separated: boolean;
  public_key_b64: string;
  kid: string;
  license_key: string | null;
  fingerprint: string;
  expired: boolean;
  /** `data.id` of the machine the file describes. */
  machine_id: string;
  /** The signed `license_id` / `policy_id` of that machine. */
  license_id: string;
  policy_id: string;
  /** The server's Rust variant name (`MlDsa87Sign`). */
  scheme: string;
}

interface MachineCert {
  enc: string;
  sig: string;
  alg: string;
}

/** Every fixture in the manifest, as `[name, entry]` pairs, sorted by name. */
export function loadMachineFixtureManifest(): [string, MachineFixtureEntry][] {
  const raw = readFileSync(new URL("manifest.json", FIXTURE_DIR), "utf8");
  const entries = Object.entries(JSON.parse(raw) as Record<string, MachineFixtureEntry>);
  if (entries.length === 0) {
    throw new Error("machine-file fixture manifest is empty — the fixture set failed to load");
  }
  return entries.sort(([a], [b]) => a.localeCompare(b));
}

/** Reads a fixture's PEM text. */
export function readMachineFixturePem(entry: MachineFixtureEntry): string {
  return readFileSync(new URL(entry.file, FIXTURE_DIR), "utf8");
}

/** The `{ licenseKey, fingerprint }` an encrypted fixture needs, or `undefined`. */
export function keyMaterialFor(
  entry: MachineFixtureEntry,
): { licenseKey: string; fingerprint: string } | undefined {
  if (entry.license_key === null) return undefined;
  return { licenseKey: entry.license_key, fingerprint: entry.fingerprint };
}

/** Decodes a fixture's public key with `Buffer`, not with the module under test. */
export function publicKeyFor(entry: MachineFixtureEntry): Uint8Array {
  return new Uint8Array(Buffer.from(entry.public_key_b64, "base64"));
}

function certOf(pem: string): MachineCert {
  const trimmed = pem.trim();
  const body = trimmed.slice(HEADER.length, trimmed.length - FOOTER.length).trim();
  return JSON.parse(Buffer.from(body, "base64").toString("utf8")) as MachineCert;
}

/** Reads a fixture's inner `{ enc, sig, alg }` without going through the SDK. */
export function readMachineCert(entry: MachineFixtureEntry): MachineCert {
  return certOf(readMachineFixturePem(entry));
}

/**
 * Re-wraps a certificate after patching its `{ enc, sig, alg }` — for the
 * negative cases. `alg` is not covered by the signature, so rewriting it needs
 * no re-signing, which is why the `alg` gate has to hold on its own.
 */
export function rewrapMachinePem(pem: string, patch: Partial<MachineCert>, label = "MACHINE FILE"): string {
  const encoded = Buffer.from(JSON.stringify({ ...certOf(pem), ...patch }), "utf8").toString("base64");
  return `-----BEGIN ${label}-----\n${encoded}\n-----END ${label}-----`;
}

/**
 * Reads a fixture's signed `meta` claims with Node's own crypto, so the specs
 * can anchor their reference clock to the file's own `iat` (a fixture's `exp`
 * is `iat ± 3600`, so a wall-clock comparison would go red an hour after the
 * fixtures were minted). No signature is checked here.
 */
export async function signedClaimsOf(
  entry: MachineFixtureEntry,
): Promise<{ iat: number; exp?: number; jti: string; kid: string }> {
  const { enc } = readMachineCert(entry);
  let plaintext: Buffer;
  if (entry.license_key === null) {
    plaintext = Buffer.from(enc, "base64");
  } else {
    const dot = enc.indexOf(".");
    const key = new Uint8Array(
      hkdfSync(
        "sha256",
        Buffer.from(entry.license_key, "utf8"),
        Buffer.from("tamga:machine-file-key-v1", "utf8"),
        Buffer.from(entry.fingerprint, "utf8"),
        32,
      ),
    );
    const cryptoKey = await webcrypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"]);
    plaintext = Buffer.from(
      await webcrypto.subtle.decrypt(
        { name: "AES-GCM", iv: Buffer.from(enc.slice(0, dot), "base64"), tagLength: 128 },
        cryptoKey,
        Buffer.from(enc.slice(dot + 1), "base64"),
      ),
    );
  }
  return (JSON.parse(plaintext.toString("utf8")) as { meta: { iat: number; exp?: number; jti: string; kid: string } })
    .meta;
}
