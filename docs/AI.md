# Guide for coding agents

This package evaluates application authorization. Treat its inputs and contracts as security boundaries.

1. Map only a revalidated `AuthenticatedIdentity`; never infer roles or permissions from identity fields, route parameters, headers, or request bodies.
2. Resolve tenant context from trusted application state. Resolve resources through tenant-aware storage before constructing `AuthorizationResource`.
3. Implement provider ports without a permissive fallback. Return explicit `DENY` for revocations and re-read assignments or document a tested invalidation strategy.
4. Keep decisions explicit. `UNAVAILABLE` and `DENIED` both block the operation; middleware returns generic 503/403 responses.
5. Preserve deny-overrides precedence. Do not add an affirmative shortcut, wildcard permission, implicit superuser, or exception that bypasses tenant checks.
6. Keep manager/provider state safe for concurrent requests, Fibers, and workers. Do not cache principals, request objects, tenant context, or decisions globally.
7. Keep audit data redacted. Never log request/resource objects, IDs, exception messages, permission-provider results, or tenant identifiers by default.
8. Run `composer check`, inspect `THREAT-MODEL.md`, and add regression tests for every change to policies, providers, hierarchy, middleware, or context handling.

Do not rely on the package for a tenant when the application is multi-tenant but resolves none: with no tenant on either side the tenant boundary does not run.

The consuming application owns role names, permission storage, tenant predicates, resource loading, cross-tenant administrative policy, CSRF, and any cache invalidation.
9. Treat only `isGranted()` (or `allows()`) as permission. `isDenied()` is false for `UNAVAILABLE`; never branch on it alone.
10. Never serialize decisions, requests, contexts, resources, or principals into caches, queues, or sessions.
