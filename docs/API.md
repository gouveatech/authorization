# Public API

All public classes use the `GouveaTech\Authorization\` namespace.

## Identity and input

- `Identity\AuthorizationPrincipal` maps Authentication's immutable `AuthenticatedIdentity`. It carries subject, identifier, context, and credential version; it has no role or permission properties.
- `Identity\PrincipalReference` identifies an owner by subject, identifier, and context, excluding credential version.
- `Permission\PermissionName` and `Role\RoleName` are bounded, validated identifiers. Wildcards are rejected.
- `Context\AuthorizationContext` carries trusted scalar context attributes, an optional tenant reference, and an optional correlation ID.
- `Context\TenantReference` preserves integer/text ID types and can adapt Multitenant's `TenantId`.
- `Request\AuthorizationResource` contains authoritative resource type, identifier, owner reference, tenant reference, and optional domain object.
- `Request\AuthorizationRequest` combines the explicit inputs for one check and cannot be serialized.

## Providers and rules

- `Contract\RoleAssignmentProviderInterface::rolesFor()` loads assigned roles from trusted storage.
- `Contract\PermissionAssignmentProviderInterface::directVotesFor()` and `roleVotesFor()` return explicit `AuthorizationVote` values for one exact permission and context.
- `Role\RoleHierarchy` validates and expands optional child-to-parent inheritance.
- `Contract\AuthorizationPolicyInterface` exposes `name()`, `supports()`, and `vote()`.
- `Policy\AuthorizationGate` maps one `PermissionName` to a typed callback.
- `Policy\ResourceOwnershipPolicy` grants or denies ownership for a configured list of permissions.
- `Policy\TenantBoundaryPolicy` denies when tenant context or resource metadata is missing/mismatched. The manager applies it when the request includes a resource and either the context or the resource carries a tenant; with no tenant on either side it does not run (see THREAT-MODEL.md).
- `Contract\CrossTenantAuthorizationInterface` is an application-owned check for exceptional cross-tenant access.
- `Provider\DenyAllRoleAssignmentProvider` and `DenyAllPermissionAssignmentProvider` are safe bootstrap adapters.

## Decision and audit

- `Decision\AuthorizationVote`: `GRANT`, `DENY`, or `ABSTAIN`.
- `Decision\AuthorizationOutcome`: `GRANTED`, `DENIED`, or `UNAVAILABLE`.
- `Decision\AuthorizationDecision::isGranted()` is the only positive authorization result. Never write "proceed unless `isDenied()`": `UNAVAILABLE` is not `DENIED`.
- `Authorization\AuthorizationManager::decide()` returns an explicit result. `allows()` returns false for both denial and operational failure.
- `Contract\AuthorizationAuditHookInterface` receives a redacted `Audit\AuthorizationAuditEvent`. A configured audit failure returns `UNAVAILABLE`. When a provider or policy failure causes `UNAVAILABLE`, the event's `failureType` holds only the exception class name; it is `null` otherwise.

## Integration

- `Http\AuthenticationAuthorizationRequestResolver` reads the Authentication request identity attribute and delegates context/resource resolution to consumer adapters.
- `Http\AuthorizationMiddleware` is PSR-15 and accepts PSR-17 factories. It maps missing identity to 401, denial to 403, and unavailable authorization to 503; all responses use `Cache-Control: no-store`.
- `Core\AuthorizationServiceProvider` registers a preconstructed manager with Core.

## Limits and serialization

- A provider call may yield at most 1,024 votes; a principal may have at most 512 assigned roles and 512 effective roles. Exceeding a limit returns `UNAVAILABLE`.
- `AuthorizationDecision`, `AuthorizationRequest`, `AuthorizationContext`, `AuthorizationResource`, `AuthorizationPrincipal`, and `PrincipalReference` cannot be serialized or unserialized. `RoleName`, `PermissionName`, and `TenantReference` can, and revalidate on restore.
