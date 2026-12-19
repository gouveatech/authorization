# Guide for coding agents

This package evaluates application authorization. Treat its inputs and contracts as security boundaries.

1. Map only a revalidated `AuthenticatedIdentity`; never infer roles or permissions from identity fields, route parameters, headers, or request bodies.
2. Choose `AuthorizationTenantMode` explicitly. For multitenant applications use `STRICT_MULTITENANT`, resolve tenant context from trusted application state, and implement `TenantMembershipProviderInterface` against authoritative membership. Resolve resources through tenant-aware storage before constructing `AuthorizationResource`.
3. Implement provider ports without a permissive fallback. Return explicit `DENY` for revocations and re-read assignments or document a tested invalidation strategy.
4. Keep decisions explicit. Only `isGranted()` allows the operation; inspect `outcome` to distinguish `DENIED` and `UNAVAILABLE`. Middleware returns generic 403/503 responses, and delegates missing identity to an explicit session or HTTP-challenge responder.
5. Preserve deny-overrides precedence. Do not add an affirmative shortcut, wildcard permission, implicit superuser, or exception that bypasses tenant checks.
6. Keep manager/provider state safe for concurrent requests, Fibers, and workers. Do not cache principals, request objects, tenant context, or decisions globally.
7. Keep audit data redacted. Never log request/resource objects, IDs, exception messages, permission-provider results, or tenant identifiers by default.
8. Run `composer check`, inspect `THREAT-MODEL.md`, and add regression tests for every change to policies, providers, hierarchy, middleware, or context handling.

Strict mode denies when no trusted tenant is resolved and verifies principal membership even for global resources and requests without a resource. Mark shared resources explicitly with `AuthorizationResourceScope::GLOBAL`. Use the middleware's authorized-resource request attribute in the handler; it is the exact object authorized, but concurrent persistence changes still require transactions, locks or revalidation.

The consuming application owns role names, permission storage, tenant predicates, resource loading, cross-tenant administrative policy, CSRF, and any cache invalidation.
9. Do not use the removed `isDenied()` method. `isGranted()` is the only positive result; inspect `outcome` when code needs to distinguish denial from dependency unavailability.
10. Never serialize decisions, requests, contexts, resources, or principals into caches, queues, or sessions.
