/**
 * {@link SigningKeySet} — the trusted ML-DSA-87 keys an offline file is
 * allowed to have been signed by, indexed by the `kid` computed from each key.
 *
 * ## Why a set
 *
 * An account rotates its signing key, and files signed before the rotation stay
 * authentic. Verifying against one embedded key refuses all of them the moment
 * the account rotates; a set holding the current key and every retired one
 * keeps them verifying.
 *
 * ## How it is used, and why that is safe
 *
 * Every key the set holds is tried against the signature over `enc`'s base64
 * string **before a single byte of `enc` is decoded**, so the only bytes that
 * ever reach a decoder, a cipher or the JSON parser are bytes a trusted key has
 * already vouched for. When no key verifies, the file is refused as a
 * signature failure whose message lists the kids the set holds; the unverified
 * payload is not decoded, decrypted or parsed to label the failure. A stale set
 * and a forgery therefore look the same from here: log the set's kids next to
 * the failure and compare them with the account's current key. Trying every
 * key is sound because a `SigningKeySet` can only be built from keys the caller
 * supplies, never from anything the file carries. Which source is acceptable
 * depends on who runs the code: see the trust-anchor note on
 * {@link SigningKeySet}.
 *
 * ## ML-DSA-87 only
 *
 * Every key the server publishes is an ML-DSA-87 key (`algorithm:
 * "ml_dsa_87"`, SPKI DER), and licence files, machine files, offline proofs and
 * signed validation responses are all signed with the account's active key —
 * there is no per-licence scheme. A key set therefore verifies every signed
 * format this SDK reads; what keeps one format from passing as another is the
 * FIPS 204 context string each verifier passes (`SIGNING_CONTEXTS`).
 */

import { CheckoutError, SigningKeyError } from "../errors.js";
import { isMlDsa87Spki, verifyMlDsa87, type SigningContext } from "../crypto/mlDsa.js";
import { signingKeyId, SIGNING_KEY_ID_LENGTH } from "../crypto/keyId.js";
import { base64Decode } from "../internal/base64.js";
import type { SigningKey } from "../models/signingKey.js";

/** The algorithm string the server writes for every key it publishes. */
const ML_DSA_87_ALGORITHM = "ml_dsa_87";

/** The one status that makes a fetched key live, i.e. usable for signed responses. */
const ACTIVE_STATUS = "active";

/** How many kids a failure message lists before it stops. */
const MAX_KEY_IDS_IN_MESSAGE = 8;

/**
 * A published key whose resource `id` does not equal the `kid` computed from
 * its own `publicKey`. Such a key is left out of the set.
 *
 * Reported rather than thrown — see {@link SigningKeySet.mismatches}.
 */
export interface SigningKeyIdMismatch {
  /** The `kid` the server served as the resource `id`, verbatim (untrusted text). */
  servedKeyId: string;
  /** The `kid` computed locally from `publicKey` — what the id was expected to be. */
  computedKeyId: string;
  /** The `publicKey` attribute the computation was run over, verbatim. */
  publicKey: string;
}

/**
 * A set of trusted ML-DSA-87 public keys, indexed by `kid`.
 *
 * ⚠️ **Trust anchor.** An application installed on a customer's machine or
 * site must build this with {@link SigningKeySet.fromPublicKeys} from keys
 * compiled into its build, and must never merge keys fetched at runtime into
 * it: a rogue host, a TLS-intercepting proxy or an edited config could inject
 * its own key and sign any license. Rotation is handled by shipping the new
 * public key in a release *before* rotating, and keeping retired keys in the
 * set. {@link import("../client.js").TamgaClient.getSigningKeySet} and
 * {@link SigningKeySet.fromResources} are for backends the vendor controls.
 *
 * Pass the set to
 * {@link import("./licenseFile.js").verifyLicenseFileWithKeySet} or
 * {@link import("./machineFile.js").verifyMachineFileWithKeySet}.
 *
 * Immutable once built, and cheap to hold: a rotation *adds* a key rather than
 * invalidating the ones already there, so a cached set only ever goes stale for
 * files signed *after* it was fetched. For an installed application the remedy
 * is a release carrying the new key; only a vendor backend refetches.
 *
 * Every key verifies licence files, machine files and offline proofs, which
 * can predate a rotation. A signed validation response is live and always
 * signed with the active key, so only a **live** key ({@link isLive}) is used
 * for one: a fetched key is live only when its `status` is exactly `"active"`
 * and it has no `retired` value; a pinned key is live unless the application
 * passed it as retired.
 */
export class SigningKeySet {
  /** `kid` → SPKI DER public key (2614 bytes), in insertion order. */
  private readonly entries: ReadonlyMap<string, Uint8Array>;

  private readonly mismatchList: readonly SigningKeyIdMismatch[];

  private readonly liveIds: ReadonlySet<string>;

  private constructor(
    entries: ReadonlyMap<string, Uint8Array>,
    mismatches: readonly SigningKeyIdMismatch[],
    live: ReadonlySet<string>,
  ) {
    this.entries = entries;
    this.mismatchList = mismatches;
    this.liveIds = live;
  }

  /**
   * Builds a key set from public keys the caller holds, each the standard
   * base64 of an ML-DSA-87 SubjectPublicKeyInfo DER (2614 bytes) — the format
   * the server publishes as `mlDsa87PublicKey` and `attributes.publicKey`.
   *
   * Each key's `kid` is derived with
   * {@link import("../crypto/keyId.js").signingKeyId}, so this works with no
   * network access at all. It is the path for an application that pins its
   * account's signing keys in its own binary; when the account rotates, ship a
   * build that lists both the new key and every old one, and files issued on
   * either side of the rotation keep verifying.
   *
   * **Strict on purpose**, unlike {@link fromResources}: a key that is not
   * valid base64 of an ML-DSA-87 SPKI throws
   * {@link import("../errors.js").SigningKeyError} of kind `"invalid-key"`
   * rather than being skipped. A typo in a key pinned in an application binary
   * must fail loudly at startup, not silently produce a set that reports every
   * genuine file as signed by an unknown key, at runtime, in the field.
   *
   * A later duplicate of a `kid` already present is ignored, so listing the
   * same key twice is harmless.
   *
   * Every key in `publicKeys` is live. Pass the keys the account no longer
   * signs with as `options.retired` (same format, same strictness): they still
   * verify files and offline proofs, but never a signed validation response. A
   * key listed in both is retired.
   */
  static fromPublicKeys(
    publicKeys: Iterable<string>,
    options: { retired?: Iterable<string> } = {},
  ): SigningKeySet {
    const entries = new Map<string, Uint8Array>();
    const live = new Set<string>();
    const retired = new Set<string>();
    for (const publicKey of options.retired ?? []) {
      const kid = addPinnedKey(entries, publicKey);
      retired.add(kid);
    }
    for (const publicKey of publicKeys) {
      const kid = addPinnedKey(entries, publicKey);
      if (!retired.has(kid)) live.add(kid);
    }
    return new SigningKeySet(entries, [], live);
  }

  /**
   * Builds a key set from the account's published key set, as returned by
   * {@link import("../client.js").TamgaClient.listSigningKeys}.
   *
   * ⚠️ Vendor backends only — an installed application must not trust keys it
   * fetched at runtime; see the trust-anchor note on {@link SigningKeySet}.
   *
   * **Each key is indexed by the `kid` computed from its own `publicKey`**,
   * never by the served resource `id`. A resource whose `id` disagrees with
   * that computation is left out and recorded in {@link mismatches}: the served
   * id is just text in a response, and a set that indexed by it could be made
   * to hold a key under a kid that is not its own.
   *
   * **Lenient where {@link fromPublicKeys} is strict, and for the opposite
   * reason:** this input is the server's whole key history, and one unusable
   * row — a future non-ML-DSA-87 algorithm, a legacy key that does not decode,
   * a mismatched id — must not strand every file the account has already
   * signed. Such entries are skipped. Compare {@link size} against the number
   * of resources fetched if you need to know something was dropped.
   *
   * ⚠️ Retired keys are kept, deliberately: files signed before a rotation
   * still verify with them. Filtering on `attributes.status === "active"`
   * reintroduces the exact defect this class exists to fix. Liveness is an
   * allowlist instead ({@link isLive}): only a key whose `status` is exactly
   * `"active"` and which has no `retired` value may verify a signed
   * validation response. A missing, unknown or differently cased status is
   * not live.
   */
  static fromResources(resources: Iterable<SigningKey>): SigningKeySet {
    const entries = new Map<string, Uint8Array>();
    const mismatches: SigningKeyIdMismatch[] = [];
    const live = new Set<string>();

    for (const resource of resources) {
      const { algorithm, publicKey, status, retired } = resource.attributes;
      if (algorithm.toLowerCase() !== ML_DSA_87_ALGORITHM) continue;

      const bytes = decodeMlDsa87PublicKey(publicKey);
      if (bytes === undefined) continue;

      const computedKeyId = signingKeyId(publicKey);
      if (computedKeyId !== resource.id) {
        mismatches.push({ servedKeyId: resource.id, computedKeyId, publicKey });
        continue;
      }
      if (entries.has(computedKeyId)) continue;
      entries.set(computedKeyId, bytes);
      if (status === ACTIVE_STATUS && retired === undefined) live.add(computedKeyId);
    }

    return new SigningKeySet(entries, mismatches, live);
  }

  /**
   * The SPKI DER public key (2614 bytes) this set holds under `kid`, or `undefined`.
   *
   * Matching is exact and case-sensitive: every kid is lowercase hex.
   */
  find(keyId: string): Uint8Array | undefined {
    return this.entries.get(keyId);
  }

  /** Whether this set holds a key under `kid`. */
  has(keyId: string): boolean {
    return this.entries.has(keyId);
  }

  /**
   * Whether the key under `kid` is live: one the account signs with now, and so
   * the only kind that may verify a signed validation response. For
   * {@link fromResources}, `status` exactly `"active"` with no `retired` value;
   * for {@link fromPublicKeys}, any key not passed as `retired`. `false` for a
   * kid the set does not hold. Every held key, live or not, verifies files and
   * offline proofs.
   */
  isLive(keyId: string): boolean {
    return this.liveIds.has(keyId);
  }

  /**
   * How many usable keys the set holds.
   *
   * An empty set is not an error — every verification through it fails — but
   * it is almost always a sign that the fetch or the embedded key list is
   * wrong.
   */
  get size(): number {
    return this.entries.size;
  }

  /**
   * The `kid`s this set can verify against, in insertion order. Every one is
   * computed locally from its key. Signature failures list them in their
   * message, so a log line says what was on hand.
   */
  get keyIds(): readonly string[] {
    return [...this.entries.keys()];
  }

  /**
   * Published keys whose resource `id` disagreed with the `kid` computed from
   * their own `publicKey`, from the {@link fromResources} call that built this
   * set. Always empty for a set built by {@link fromPublicKeys}, which derives
   * every id itself and so has nothing to disagree with.
   *
   * Such a key is **left out of the set**, and recorded rather than thrown so
   * that one bad row does not strand every file the account ever signed. A
   * non-empty list means one of three things, all worth an alert: this SDK's
   * `kid` computation has drifted from the server's, the server changed how it
   * derives the id, or the response was altered in transit. `servedKeyId` is
   * untrusted text; escape it before logging it.
   */
  get mismatches(): readonly SigningKeyIdMismatch[] {
    return this.mismatchList;
  }
}

/** Adds one pinned key to `entries` (first one wins), throwing `"invalid-key"` for a bad one. Returns its kid. */
function addPinnedKey(entries: Map<string, Uint8Array>, publicKey: string): string {
  const bytes = decodeMlDsa87PublicKey(publicKey);
  if (bytes === undefined) {
    throw SigningKeyError.invalidKey("expected standard base64 of a 2614-byte ML-DSA-87 SubjectPublicKeyInfo");
  }
  const kid = signingKeyId(publicKey);
  if (!entries.has(kid)) entries.set(kid, bytes);
  return kid;
}

/**
 * Decodes a standard-base64 ML-DSA-87 SPKI public key, or `undefined` if it is
 * not valid base64 of exactly the 2614-byte `id-ml-dsa-87` SPKI shape.
 *
 * Returns rather than throws so the two builders can impose their own,
 * deliberately opposite, policies on a bad key.
 */
function decodeMlDsa87PublicKey(publicKeyBase64: string): Uint8Array | undefined {
  let bytes: Uint8Array;
  try {
    bytes = base64Decode(publicKeyBase64);
  } catch {
    return undefined;
  }
  return isMlDsa87Spki(bytes) ? bytes : undefined;
}

/**
 * Whether `keyId` is shaped like a `kid` the server emits: exactly
 * {@link import("../crypto/keyId.js").SIGNING_KEY_ID_LENGTH} lowercase hex
 * characters. Check a kid that came from outside (a response, a log) with this
 * before using or echoing it.
 */
export function isWellFormedKeyId(keyId: string): boolean {
  return keyId.length === SIGNING_KEY_ID_LENGTH && /^[0-9a-f]+$/.test(keyId);
}

/**
 * Requires a **verified** payload to carry a string `kid` claim: every file
 * names the key that signed it, so one without is malformed. Never called on
 * unverified bytes, and the claim is not echoed anywhere.
 *
 * Shared by both file formats, whose payloads carry the same `meta` block built
 * from the same server-side struct.
 *
 * Not part of the public surface — an internal helper for
 * `src/checkout/licenseFile.ts` and `src/checkout/machineFile.ts`.
 */
export function requireKeyIdClaim(plaintext: Uint8Array): void {
  let payload: unknown;
  try {
    payload = JSON.parse(new TextDecoder().decode(plaintext));
  } catch (error) {
    throw CheckoutError.invalidJson(error instanceof Error ? error.message : String(error));
  }
  if (typeof payload !== "object" || payload === null) {
    throw CheckoutError.invalidJson('expected {"data": ..., "meta": {"kid": ...}}');
  }
  const meta = (payload as { meta?: unknown }).meta;
  if (typeof meta !== "object" || meta === null || Array.isArray(meta)) {
    throw CheckoutError.invalidJson(
      "payload is missing the signed 'meta' claims (this looks like a file from an older format)",
    );
  }
  const kid = (meta as { kid?: unknown }).kid;
  if (typeof kid !== "string") {
    throw CheckoutError.invalidJson(
      "payload's signed 'meta' claims carry no 'kid'",
    );
  }
}

/**
 * Tries every key the set holds against `signature` over `message` under the
 * FIPS 204 `context` of the format being verified, returning the first key that
 * verifies, or `undefined` when none does.
 *
 * This runs BEFORE a single byte of `enc` is decoded, so on the success path
 * nothing attacker-chosen ever reaches a decoder, a cipher or the JSON parser.
 * It is sound because a set can only be built from keys the caller supplies,
 * never from anything the file carries.
 *
 * Not part of the public surface — an internal helper for
 * `src/checkout/licenseFile.ts` and `src/checkout/machineFile.ts`.
 */
export function findVerifyingKey(
  keySet: SigningKeySet,
  message: Uint8Array,
  signature: Uint8Array,
  context: SigningContext,
): Uint8Array | undefined {
  for (const keyId of keySet.keyIds) {
    const publicKey = keySet.find(keyId);
    if (publicKey !== undefined && verifyMlDsa87(message, signature, publicKey, context)) return publicKey;
  }
  return undefined;
}

/**
 * The message for a signature no key in `keySet` verified: the failure plus the
 * kids the set holds (at most {@link MAX_KEY_IDS_IN_MESSAGE}). Every kid in a
 * set is computed locally from its key, so the text is lowercase hex and cannot
 * inject anything into a log line.
 *
 * Not part of the public surface.
 */
export function noVerifyingKeyMessage(keySet: SigningKeySet): string {
  const ids = keySet.keyIds;
  if (ids.length === 0) return "signature verification failed: the key set holds no keys";
  const listed = ids.slice(0, MAX_KEY_IDS_IN_MESSAGE).join(", ");
  const more = ids.length > MAX_KEY_IDS_IN_MESSAGE ? `, and ${ids.length - MAX_KEY_IDS_IN_MESSAGE} more` : "";
  return `signature verification failed: no key in the key set verified it (kids: ${listed}${more})`;
}
