---
"@tamga/sdk": patch
---

Signed validation replies are verified over the bytes the server sent. A signed
request now carries `Accept-Encoding: identity`, and a signed reply that nevertheless
declares a content-coding (`gzip`, `br`, ...) is refused with
`RESPONSE_SIGNATURE_INVALID` instead of being hashed after decompression. Also
documents that `SIGNING_KEY_MISSING` (422) surfaces from signed validation calls as
`SigningKeyMissingError` even with `require: false`. The mapping of
`LICENSE_SUSPENDED` / `LICENSE_EXPIRED` (401 and 422) and `BODY_INVALID` (422) keys on
the error code, not the HTTP status, and is now pinned by tests.
