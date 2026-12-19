# Architecture

## Responsibilities

Authorization answers whether an authenticated principal may perform one named action against an optional domain resource under a trusted context. It does not authenticate users, load resources, define a user schema, persist permissions, or enforce database predicates.

The consumer owns role and permission storage, resource loading, tenant resolution, contextual attributes, and any exceptional cross-tenant administrative rule. Authentication owns proof of identity and per-request identity revalidation. Authorization consumes only the immutable `AuthenticatedIdentity` contract.

## Decision path

```text
Authentication identity attribute
          │
          ▼
AuthorizationPrincipal + trusted context + loaded resource
          │
          ├── tenant boundary veto
          ├── individual permission provider
          ├── assigned roles → validated hierarchy → role permissions
          ├── action gates
          └── resource policies / ownership rules
                    │
                    ▼
        GRANTED | DENIED | UNAVAILABLE
                    │
          optional redacted audit hook
                    │
                    ▼
               PSR-15 response
```

The manager carries immutable provider and rule references only. Identity, context, and resource are method arguments on every call. It stores no current principal, tenant, decision cache, or Fiber-local/static state. Providers must read current assignments and apply trusted tenant filters on each call; application caches must be invalidated when permissions are revoked.

## RBAC and composition

`RoleAssignmentProviderInterface` returns roles from trusted storage. `RoleHierarchy` optionally expands child roles to their parents and rejects cycles before the manager is used. `PermissionAssignmentProviderInterface` separately returns zero or more direct votes and votes for each effective role. This gives the consumer a simple place to adapt its own schema while keeping role and permission resolution testable.

Gates cover named actions, including actions without a domain object. Policies vote on complete requests and can inspect the loaded resource. A policy can grant, deny, or abstain. The fixed combination rule is deny-overrides: any denial blocks all grants; otherwise at least one grant permits; no grant means denial. The strategy is not configurable because an affirmative-first strategy could let a conflicting allow bypass a policy veto.

This borrows the useful division in Laravel between action gates and resource-oriented policies, and the support/vote/abstain composition used by Symfony voters. It replaces framework-specific facades, ORM coupling, and configurable affirmative/consensus strategies with explicit typed inputs and one fail-closed rule. See [Laravel authorization](https://laravel.com/docs/13.x/authorization) and [Symfony voters](https://symfony.com/doc/current/security/voters.html).

## Tenancy and object ownership

`AuthorizationContext` and `AuthorizationResource` may carry type-preserving tenant references. When either the trusted context or a resolved resource identifies a tenant, the other side must also identify the same tenant or the mandatory boundary denies. A consumer may provide `CrossTenantAuthorizationInterface` for a narrowly defined administrative exception when both tenant references are present but differ. Such approval only clears the tenant veto; a separate permission or policy must still grant the requested action.

`ResourceOwnershipPolicy` compares the resource's trusted owner reference with the immutable principal reference for explicitly configured permissions. It does not fetch the resource. The application must first perform tenant-aware lookup and construct `AuthorizationResource` from authoritative fields.

## HTTP and Core integration

`AuthorizationMiddleware` implements PSR-15 and receives a request resolver, permission, PSR-17 response/stream factories, and manager. `AuthenticationAuthorizationRequestResolver` reads `AuthenticatedIdentity::REQUEST_ATTRIBUTE`; optional consumer resolvers add trusted tenant context and a database-loaded resource. Generic responses do not disclose rule names, resource existence, or provider exception text.

`AuthorizationServiceProvider` registers a prebuilt, stateless manager in Core. Direct construction and use of the manager needs neither Core nor a complete web application; PSR-15 interfaces are required only because the middleware is part of this package's public runtime API.

## Persistence boundary

There is no built-in PDO, ORM, schema, or cache. The permission provider must:

- use bound values and allowlisted identifiers;
- constrain every role/permission query by the principal's trusted context and tenant;
- return explicit DENY for revocations, including conflicting rows;
- read current assignments or implement a proven invalidation mechanism;
- return operational failures as exceptions, which the manager converts to `UNAVAILABLE`.

The package does not consider tenant selection or a role name supplied by a client to be evidence of authorization.
