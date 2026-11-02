---
title: 'identitygin: remove `ContextClaimsKey`/`ContextMethodKey` and the `Claims` fallback'
priority: p3
section: identity
topics:
    - identitygin
---

`RequireAuth` writes only the typed keys, and `SetClaimsForTest` is the explicit test seam. Finance and finance-bus tests migrate to it when they move to v3
