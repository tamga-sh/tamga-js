---
"@tamga/sdk": minor
---

Hardware fingerprint detection, opt in and additive.

`detectFingerprint(accountId, { sources, allowOsInstallIds })` (and `detectFingerprintSync`, and `client.detectFingerprint()`) reads one hardware identifier of the machine and returns a `HardwareFingerprint`: a namespaced SHA-256 `value` plus the `source` it came from and its `strength`. Linux reads files and needs nothing. Windows and macOS go through `koffi`, an **optional peer dependency** (`npm i koffi`); without it those platforms report `not-on-this-platform` with that hint. No process is spawned, no raw identifier is logged, formatted or cached, and OS-install ids (`machine-id`, `MachineGuid`) are refused unless `allowOsInstallIds` is set. The browser build contains neither `node:fs` nor `koffi`; Deno and Bun are not supported by this feature yet. New errors: `NoUsableSourceError`, `InvalidNamespaceError`, `FingerprintUsageError`.

`activateMachine` now accepts `string | HardwareFingerprint` and writes `metadata.fingerprint` (`{ scheme: "custom" }` for a string, `{ scheme, source, strength }` for a detected one).

**Behaviour change of the existing string path:** a plain-string `activateMachine` call now also sends `metadata.fingerprint = { scheme: "custom" }`, and the key is reserved: a caller whose own `metadata` already holds a top-level `fingerprint` key (any value, `null` included) now gets a `FingerprintUsageError` before any request is sent, instead of having it sent through. A `metadata` argument that is not a plain object (a string, number, array, `Map` or class instance; an object from another realm or with no prototype is fine) now throws `FingerprintUsageError` (`kind: "invalid-metadata"`) before any request, where it used to be reshaped by the object spread or sent as it was. Signatures are source-compatible. `computeFingerprint` is unchanged, and no stored fingerprint is ever rewritten.
