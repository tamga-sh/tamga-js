---
"@tamga/sdk": minor
---

Add offline (air-gapped) activation as the new `@tamga/sdk/offline` subpath, so the main entry does not grow: `OfflineActivator` builds activation, renewal and deactivation requests, imports the signed `.tamga` bundle, and re-verifies it at every start against a clock-rollback-proof trusted time, with a sealed state store (`FileStateBackend` on Node.js, any `StateBackend` elsewhere). `@tamga/sdk/testing` gains `buildOfflineBundle`, `wrapOfflineBundle` and `TEST_ALG_OFFLINE_BUNDLE`.
