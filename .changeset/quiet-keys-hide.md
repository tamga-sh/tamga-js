---
"@tamga/sdk": patch
---

Security hardening. Network error messages no longer include the request query string, which carries the credential when the `{ kind: "query" }` auth transport is used. Offline license and machine files now refuse a signed `exp` claim that is present but not a number instead of treating it as "never expires". Dev-tooling dependency resolutions were refreshed within their existing ranges (vite, esbuild, brace-expansion, glob, minimatch, source-map-js, and others).
