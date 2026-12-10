/**
 * A known ML-DSA-87 signature that Node's native verifier must accept under
 * its own FIPS 204 context and refuse under any other before this SDK trusts
 * it (see `mlDsaNative.ts`). Node 24.6 and 24.7 import ML-DSA-87 keys but
 * ignore the `context` option, so a probe that only imports a key would hand
 * the SDK a verifier that cannot tell one signed format from another.
 *
 * The key is a throwaway, trusted by nothing: its 32-byte seed is
 * SHA-256("tamga-js native ML-DSA-87 self-test key"), that is
 * `59ede9353d1bd847b8b165dd7b0f0ee6a13e9e1de4adc13fa03f39f889d7056e`. It was
 * signed once with OpenSSL 3.5 and checked with `@noble/post-quantum`; the test
 * suite verifies it with both again. ML-DSA signing is hedged, so re-signing gives different
 * bytes: this is a verify-only vector.
 *
 * Imported only by `mlDsaNative.ts`, so the browser build never carries it.
 */

/** The ML-DSA-87 SPKI DER (2614 bytes), standard base64. */
export const SELF_TEST_PUBLIC_KEY = [
  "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",
  "Ool7nYgqizTHz0wfk6dSgIuEyjb6Xg==",
].join("");

/** The signed message, as UTF-8. */
export const SELF_TEST_MESSAGE = "tamga-js native ML-DSA-87 self-test";

/** The context the signature was made under. */
export const SELF_TEST_CONTEXT = "tamga-js/native-self-test/v1";

/** A different context, under which the signature must NOT verify. */
export const SELF_TEST_OTHER_CONTEXT = "tamga-js/native-self-test/other";

/** The signature (4627 bytes), standard base64. */
export const SELF_TEST_SIGNATURE = [
  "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",
  "wdf8AAAAAAAAAAAJEBcdJS84Qw==",
].join("");
