# Security-hardening golden vectors

`response-signature.json` and `offline-proof-v2.json` are copied byte for byte
from `docs/plans/2026-11-30-security-hardening/vectors/` of the tamga-sdk
workspace. They are produced by that folder's deterministic `gen_vectors.py`
(Ed25519 seed `01 02 … 20`) and are shared by all eight SDKs and the server, so
they must not be edited here. If a vector changes, re-copy both files.
