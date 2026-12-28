---
"@tamga/sdk": patch
---

Fix `400` from `incrementEntitlementUsage` and `decrementEntitlementUsage` called
without an amount: a request with no body no longer sends a `Content-Type`.
