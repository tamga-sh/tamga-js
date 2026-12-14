---
"@tamga/sdk": minor
---

Add offline (air-gapped) activation: `OfflineActivator` builds activation, renewal and deactivation requests, imports the signed `.tamga` bundle, and re-verifies it at every start against a clock-rollback-proof trusted time, with a sealed state store (`FileStateBackend` on Node.js, any `StateBackend` elsewhere). `@tamga/sdk/testing` gains `buildOfflineBundle`.
