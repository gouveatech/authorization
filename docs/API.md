# Public API

All public classes use the `GouveaTech\Authorization\` namespace.

## Identity and input

- `Identity\AuthorizationPrincipal` maps Authentication's immutable `AuthenticatedIdentity`. It carries subject, identifier, context, and credential version; it has no role or permission properties.
- `Identity\PrincipalReference` identifies an owner by subject, identifier, and context, excluding credential version; it can also bind the reference to a tenant when ownership IDs are tenant-local.
- `Permission\PermissionName` and `Role\RoleName` are bounded, validated identifiers. Wildcards are rejected.
- `Context\AuthorizationContext` carries trusted scalar context attributes, an optional tenant reference, and an optional correlation ID.
- `Context\TenantReference` preserves integer/text ID types and can adapt Multitenant's `TenantId`.
- `Request\AuthorizationResource` contains authoritative resource type, identifier, owner reference, tenant reference, optional domain object, and explicit `AuthorizationResourceScope` (`TENANT_SCOPED` by default or `GLOBAL`). A global resource cannot carry a tenant reference.
- `Request\AuthorizationRequest` combines the explicit inputs for one check and cannot be serialized.

## Providers and rules

- `Contract\RoleAssignmentProviderInterface::rolesFor()` loads assigned roles from trusted storage.
- `Contract\PermissionAssignmentProviderInterface::directVotesFor()` and `roleVotesFor()` return explicit `AuthorizationVote` values for one exact permission and context.
- Optional `Contract\BatchPermissionAssignmentProviderInterface::roleVotesForRoles()` resolves votes for all effective roles in one provider operation. The manager falls back to `roleVotesFor()` for simple providers. Batch providers must return an array with one entry per requested role, keyed by `RoleName::$value` (empty list when a role has no votes), including every DENY; a missing, extra or non-iterable entry makes the decision `UNAVAILABLE`. Deny-overrides remains in force across all entries.
- `Contract\TenantMembershipProviderInterface::belongsTo()` proves principal membership from authoritative state. A known non-member returns false; an inability to determine membership throws and becomes `UNAVAILABLE`.
- `Role\RoleHierarchy` validates and expands optional child-to-parent inheritance.
- `Contract\AuthorizationPolicyInterface` exposes `name()`, `supports()`, and `vote()`.
- `Policy\AuthorizationGate` maps one `PermissionName` to a typed callback.
- `Policy\ResourceOwnershipPolicy` grants or denies ownership for a configured list of permissions.
- `Authorization\AuthorizationTenantMode` makes the manager choose `SINGLE_TENANT` or `STRICT_MULTITENANT` explicitly. Strict mode requires tenant context and a positive membership check on every request, including resource-less and global-resource requests.
- `Policy\TenantBoundaryPolicy` applies to tenant-scoped resources. It denies when context or target resource tenant metadata is missing/mismatched; a global resource skips only that target comparison. An explicit cross-tenant check can clear the mismatch veto but cannot grant the requested permission.
- `Contract\CrossTenantAuthorizationInterface` is an application-owned check for exceptional cross-tenant access.
- `Provider\DenyAllRoleAssignmentProvider` and `DenyAllPermissionAssignmentProvider` are safe bootstrap adapters.

## Decision and audit

- `Decision\AuthorizationVote`: `GRANT`, `DENY`, or `ABSTAIN`.
- `Decision\AuthorizationOutcome`: `GRANTED`, `DENIED`, or `UNAVAILABLE`.
- `Decision\AuthorizationDecision::isGranted()` is the only positive authorization predicate. `isDenied()` was removed from this pre-release API because it encouraged callers to conflate `DENIED` and `UNAVAILABLE`; inspect `outcome` to distinguish them. `isUnavailable()` remains a convenience predicate.
- `Authorization\AuthorizationManager::decide()` returns an explicit result. `allows()` returns false for both denial and operational failure.
- `Contract\AuthorizationAuditHookInterface` receives a redacted `Audit\AuthorizationAuditEvent`. A configured audit failure returns `UNAVAILABLE`. When a provider or policy failure causes `UNAVAILABLE`, the event's `failureType` holds only the exception class name; it is `null` otherwise.

## Integration

- `Http\AuthenticationAuthorizationRequestResolver` reads the Authentication request identity attribute and delegates context/resource resolution to consumer adapters.
- `Http\AuthorizationMiddleware` is PSR-15 and accepts PSR-17 factories plus a required `AuthenticationFailureResponderInterface`. Use `SessionLoginRedirectResponder` for session authentication, or `WwwAuthenticateResponder` with the actual configured scheme for HTTP authentication. Explicit 401 responses include the configured `WWW-Authenticate`; a custom invalid 401 is converted to 503. Session failure redirects instead. Denials are 403 and unavailable results 503. All responses use `Cache-Control: no-store`.
- On a grant, the middleware replaces `AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE` with the exact resolved resource (or removes it when no resource was authorized) before calling the handler.
- `Core\AuthorizationServiceProvider` registers a preconstructed manager with Core.

## Limits and serialization

- All permission and policy sources together may yield at most 1,024 votes per decision; a principal may have at most 512 assigned roles and 512 effective roles. Exceeding a limit returns `UNAVAILABLE`.
- `AuthorizationDecision`, `AuthorizationRequest`, `AuthorizationContext`, `AuthorizationResource`, `AuthorizationPrincipal`, and `PrincipalReference` cannot be serialized or unserialized. `RoleName`, `PermissionName`, and `TenantReference` can, and revalidate on restore.
