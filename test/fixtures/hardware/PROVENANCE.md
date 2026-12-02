# Provenance

These files are a byte-for-byte copy of the shared `tamga-hw-v1` vectors of the hardware-fingerprint
rollout (`vectors/` next to the cross-SDK contract, `docs/plans/2026-12-02-hardware-fingerprint/`
in the tamga-sdk workspace). They were produced by that folder's `generate/` program, a
standard-library-only Python script with no SDK code, and frozen on 2026-12-02.

- Scheme: `tamga-hw-v1` (see `FROZEN`).
- Manifest: `MANIFEST.sha256`, sha256 `f6796fb15f20ce90a210c60dac6cd85beb766f8637addca58ed27b48859423dd`
  (the `manifest_sha256` recorded in `FROZEN`).
- Verified at copy time with `shasum -a 256 -c MANIFEST.sha256` (every line `OK`), and again by
  `test/hardware-vectors-parsers.spec.ts` on every test run.
- Copied on 2026-12-02. Do not edit anything here, except this file: a vector that disagrees with the code
  is reported to the contract owner, never changed in a copy. Any change to the vectors bumps the
  scheme string.

The specs iterate these files and never name a case inline:
`hardware-vectors-parsers.spec.ts` (smbios, smbios-raw, linux-udev, placeholders, normalise,
hardware-fingerprint, metadata, windows-buffers), `hardware-vectors-linux-tree.spec.ts`
(materialised into a temporary directory; skipped on Windows, which cannot create the symlinks and
`:` paths the trees need) and `hardware-vectors-detector.spec.ts` (the `ios` and `android` cases are
skipped: this SDK runs on Node and has no such platform).
