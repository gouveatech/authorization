# Integration guide

## Authentication

Register Authentication middleware before Authorization middleware. `AuthenticationAuthorizationRequestResolver` reads the `AuthenticatedIdentity::REQUEST_ATTRIBUTE` value after Authentication has revalidated the account and context. It maps the four immutable identity scalars into `AuthorizationPrincipal`; authorization data is loaded separately through providers.

```php
$resolver = new AuthenticationAuthorizationRequestResolver(
    $trustedContextResolver,
    $tenantAwareResourceResolver,
);
$middleware = new AuthorizationMiddleware(
    $manager,
    $resolver,
    new PermissionName('projects.update'),
    $responseFactory,
    $streamFactory,
    new SessionLoginRedirectResponder($responseFactory, '/login'),
);
$route->middleware($middleware);
```

The resource resolver must query the resource with a tenant predicate, then return its authoritative owner and tenant metadata. In `STRICT_MULTITENANT`, the manager requires context tenant and verifies principal membership for every request before consulting permission providers. The context resolver must still derive tenant from trusted application state. Membership errors become `UNAVAILABLE`; known non-members are `DENIED`. A context tenant alone is not proof of membership.

`AuthorizationResource` defaults to `TENANT_SCOPED`. When either context or resource tenant is present, a missing or mismatched tenant on the other side is denied unless an explicit cross-tenant policy approves the exact request. Use `AuthorizationResourceScope::GLOBAL` for intentionally shared resources; it skips target-resource tenant comparison but still requires strict-mode caller membership and a permission grant. Resource-less operations also require membership in strict mode, and providers/policies must scope their collection work to the trusted context. In `SINGLE_TENANT`, no membership lookup is performed, and passing a membership provider is refused at construction.

On grant, the middleware replaces `AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE` with the exact `AuthorizationResource` returned by the resolver, or removes a preexisting value if no resource was resolved. The handler should use this object for its operation. This prevents a client or earlier middleware from substituting the request attribute, but does not freeze persistence or eliminate TOCTOU: if a resource may change concurrently, use a transaction spanning resolution, decision and mutation, lock the relevant row as appropriate, or revalidate the resource and authorization in the write transaction. The consumer chooses suitable transaction isolation and locking.

The authorization middleware delegates missing-identity responses to a required `AuthenticationFailureResponderInterface`. For cookie sessions use `SessionLoginRedirectResponder` (302 to a validated local path, with no fictitious challenge). `WwwAuthenticateResponder` emits 401 plus `WWW-Authenticate` only for an explicitly configured actual HTTP scheme. A 403 is an authenticated denial; 503 means an authorization or integration dependency was unavailable. An earlier Authentication middleware can end the request before Authorization sees it, and owns that response. With Authentication v0.1.1, a missing or stale session identity receives `303 Location: /login` by default; applications using HTTP authentication configure a responder for their actual challenge scheme.

## RBAC adapters

Implement `RoleAssignmentProviderInterface` to load roles for `(subject, identifier, context)` and `AuthorizationContext`. Implement `PermissionAssignmentProviderInterface` to load direct and role votes for an exact permission. Map stored explicit revocations to `DENY`; duplicate conflicting grants and denials must preserve deny precedence. Use bound query values and parameterize every tenant/context filter.

The library does not define tables. A consumer might map `users` to roles and `role_permissions`, but table names, delegated-role rules, transaction boundaries, and policy administration remain application decisions. Invalidate any consumer cache when assignments are revoked.

For external persistence, implement `BatchPermissionAssignmentProviderInterface` alongside the normal permission provider to resolve the effective role set in one query/service call. Return one entry per requested role, keyed by the role name, with an empty list for a role that legitimately has no votes, and include every DENY. The manager rejects an answer that omits a requested role or adds an unrequested one as `UNAVAILABLE`, which catches accidental omissions without N+1 queries. It cannot detect a trusted adapter that returns wrong votes for a role it did cover. If omitted, the manager calls `roleVotesFor()` once per effective role, which is suitable for in-memory or naturally cheap providers. Both paths are bounded to 1,024 combined votes per decision and 512 effective roles.

## Policies and gates

Use `AuthorizationGate` for a named action without a resource. Implement `AuthorizationPolicyInterface` for resource-specific or contextual logic. `ResourceOwnershipPolicy` handles the common owner-only case for explicitly selected permissions and denies if the required resource was not resolved. Policies should use the already-loaded resource and trusted context; they should not query using raw route IDs.

Any denial wins. An ownership grant cannot override a legal-hold denial; a role grant cannot override a direct permission revocation. The only cross-tenant exception is a configured `CrossTenantAuthorizationInterface`; approval there clears the tenant veto, and the normal permission/policy evaluation must still grant.

## Multitenant

Install the optional stable package when consuming typed tenant IDs:

```sh
composer require gouveatech/multitenant:^0.1.0
```

Map `TenantContext::tenantId()` and the resource's authoritative `TenantId` with `TenantReference::fromMultitenantId()`. Integer ID `7` and text ID `"7"` remain distinct. Do not create a tenant reference directly from an untrusted request value. No schema filter is automatic; the application applies the predicate in its storage adapter.

## Core

Build one immutable manager from stateless or concurrency-safe provider/rule adapters and register it before Core boot:

```php
$app->registerProvider(new AuthorizationServiceProvider($manager));
```

The manager stores no principal or tenant. A provider that needs scoped database access should resolve that access inside each provider method using the current `ExecutionScope`; Core provides scope isolation per Fiber and work unit. Do not capture scoped services in the manager or place request state in a singleton or static property.

## Standalone

The authorization engine can be constructed without Core or a web server. Supply the providers directly, create an `AuthorizationRequest` from a verified principal and trusted domain values, then call `decide()`. Runtime PSR interfaces are present because the package also ships its optional HTTP middleware.
