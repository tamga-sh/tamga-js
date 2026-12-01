---
"@tamga/sdk": patch
---

`baseUrl` trailing-slash trimming is now linear. The previous regular expression was quadratic on a long run of slashes that did not end the string (80 000 of them took about 15 s in the constructor); reported by CodeQL as `js/polynomial-redos`. The input is the application's own configuration, so this is hardening, not a remotely reachable flaw.
