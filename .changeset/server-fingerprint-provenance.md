---
"@tamga/sdk": minor
---

Model how the server rates a machine's fingerprint (tamga-api 0.5.2). Additive: every new property is optional, so existing code and older servers keep working.

- `Machine.attributes` gains `fingerprint_scheme`, `fingerprint_source`, `fingerprint_strength` and `fingerprint_below_minimum` (read-only). `fingerprintStrengthOf(attributes)` reads an absent strength (an older server, or a `.mach` file issued before it) as `"UNREPORTED"`.
- New `FingerprintStrength` type: `"HARDWARE" | "HARDWARE_WEAK" | "OS_INSTALL" | "CUSTOM" | "UNREPORTED"` plus `(string & {})`, so a level a newer server adds keeps its string. It is the server's rating, not the lower-case `strength` that `detectFingerprint` returns.
- `Policy.attributes.fingerprint_min_strength` (optional, `null` or absent means no minimum). Warn-only: the server never refuses an activation over it.
- `listMachines({ fingerprintStrength: [...] })` sends one comma-separated `filter[fingerprint_strength]`; an empty array sends nothing.
