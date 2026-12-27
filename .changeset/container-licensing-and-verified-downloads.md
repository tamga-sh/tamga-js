---
"@tamga/sdk": minor
---

Add verified artifact downloads (`downloadArtifact`), an `environment` client
option (`Tamga-Environment`), an installation identity for containers
(`InstallationIdentity`, accepted by `activateMachine`) and the heartbeat
sequence (`pingHeartbeatWithSequence`, `startHeartbeat(…, { identity })`).

`ValidationCode` now includes `CLONE_DETECTED`.
