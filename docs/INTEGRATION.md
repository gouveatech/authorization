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
);
$route->middleware($middleware);
```

The resource resolver must query the resource with a tenant predicate, then return its authoritative owner and tenant metadata. When a tenant is present on either side, a missing or mismatched tenant on the other side is denied; when neither side has one, no tenant check runs, so a multi-tenant resolver must fail closed on its own. The middleware does not hand the authorized resource to the handler: use the same trusted lookup there or authorize again. Returning null for a route that requires a resource should leave the decision to the configured rules; `ResourceOwnershipPolicy` denies missing resources for its configured actions, and other resource-required actions should have an equivalent rule.

## RBAC adapters

Implement `RoleAssignmentProviderInterface` to load roles for `(subject, identifier, context)` and `AuthorizationContext`. Implement `PermissionAssignmentProviderInterface` to load direct and role votes for an exact permission. Map stored explicit revocations to `DENY`; duplicate conflicting grants and denials must preserve deny precedence. Use bound query values and parameterize every tenant/context filter.

The library does not define tables. A consumer might map `users` to roles and `role_permissions`, but table names, delegated-role rules, transaction boundaries, and policy administration remain application decisions. Invalidate any consumer cache when assignments are revoked.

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
