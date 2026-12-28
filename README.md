# GouveaTech Authorization

Fail-closed authorization for the GouveaTech PHP Framework: individual permissions, role-based assignments, composable policies and gates, resource ownership, tenant boundaries, and PSR-15 route middleware.

- PHP `>=8.1 <8.6`; Composer and PSR-4.
- Uses the immutable identity from `gouveatech/authentication` `^0.1.1 || ^0.2.1`; it never treats identity as proof of permission.
- No database schema, persistence adapter, universal role catalog, or mutable current-user state.
- Optional Core service-provider bridge and optional Multitenant ID adapter.
- Source-available terms apply from `v0.2.0`; the published `v0.1.0` remains under its original MIT terms.

## Install

```sh
composer require gouveatech/authorization:^0.2.0
```

The runtime dependencies are stable Packagist packages: `gouveatech/authentication` (`^0.1.1 || ^0.2.1`) and the PSR-7/17/15 interfaces. The Core service-provider bridge and Multitenant tenant-ID adapter are optional integrations; both are exercised by the development suite, and Multitenant is installed by consumers only when they use its typed tenant IDs.

## License

Authorization `0.2.0` is source-available under the combined MIT License, Commons Clause 1.0 and GouveaTech Commercial Integration and Attribution Addendum 1.0. Use, study, modification, and integration into independently functional commercial products and paid SaaS are permitted. Independent sale of Authorization itself or a substantially equivalent derivative remains restricted. Preserve the original copyright, license and attribution notices. The published `v0.1.0` remains under the MIT terms distributed with that version. This is not an Open Source license approved by the Open Source Initiative; see [LICENSE](LICENSE) for the complete terms.

## Decision model

The application implements `RoleAssignmentProviderInterface` and `PermissionAssignmentProviderInterface` against its own storage. Every call receives an `AuthorizationPrincipal`, an exact `PermissionName`, and trusted `AuthorizationContext`; the package does not query a database or cache assignments. An optional `BatchPermissionAssignmentProviderInterface` resolves permissions for all effective roles in one provider call. `AuthorizationPrincipal` is created from Authentication's `AuthenticatedIdentity` and contains no roles or permission claims.

Every manager requires an explicit tenant mode. Choose `SINGLE_TENANT` for a single-tenant application. Choose `STRICT_MULTITENANT` for tenant isolation; this requires a `TenantMembershipProviderInterface`, a trusted tenant on every request (including global and resource-less requests), and a positive authoritative membership result before permission providers run. A tenant ID in context is not membership proof. The library does not define a persistence schema.

The engine evaluates direct permissions, all assigned and inherited roles, gates, and applicable policies. Its precedence is fixed:

1. Tenant boundary denial or any explicit denial wins over every grant.
2. With no denial, at least one explicit permission, role, gate, or policy grant permits the action.
3. Absent votes and all abstentions deny by default.
4. Provider, policy, resolver, or configured audit failures produce an `UNAVAILABLE` decision. Only `GRANTED` is allowed.

Role inheritance is optional and validated as an acyclic graph at construction. Child roles inherit parent permissions; the package has no built-in role names or wildcard permissions.

## Quick start

```php
use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Role\RoleName;

$principal = AuthorizationPrincipal::fromAuthenticatedIdentity($authenticatedIdentity);
$request = new AuthorizationRequest(
    $principal,
    new PermissionName('invoices.read'),
    $trustedAuthorizationContext,
);

$decision = $authorizationManager->decide($request);
if (!$decision->isGranted()) {
    // DENIED and UNAVAILABLE are both closed. Inspect outcome for their distinct meanings.
    throw new RuntimeException('Invoice access was denied.');
}
```

The manager constructor also requires the tenant mode. In strict multitenant mode pass the membership adapter as its fourth argument; a missing tenant is `DENIED`, while membership-provider errors are `UNAVAILABLE`. The full runnable demo shows strict membership, role grants and inheritance, a global resource, a gate, ownership, tenant isolation, Core registration, and a PSR-15 route: `php examples/demo.php`.

## HTTP middleware

Create one middleware instance for each protected route and its permission. It reads the identity attribute written by `AuthenticationMiddleware`, calls trusted context/resource resolvers, and invokes the handler only after an explicit grant. Denial returns 403 and unavailable authorization returns 503, both generic and `no-store`. A missing identity is delegated to a required responder: use `SessionLoginRedirectResponder` for cookie-session applications, or `WwwAuthenticateResponder` only when the application actually uses the configured HTTP authentication scheme.

```php
use GouveaTech\Authorization\Http\AuthenticationAuthorizationRequestResolver;
use GouveaTech\Authorization\Http\AuthorizationMiddleware;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Http\Routing\Route;
use Nyholm\Psr7\Factory\Psr17Factory;

$psr17 = new Psr17Factory();
$middleware = new AuthorizationMiddleware(
    $authorizationManager,
    new AuthenticationAuthorizationRequestResolver($trustedContextResolver, $tenantAwareResourceResolver),
    new PermissionName('documents.update'),
    $psr17,
    $psr17,
    new SessionLoginRedirectResponder($psr17, '/login'),
);

// Attach $middleware to the protected HTTP route: $route->middleware($middleware).
```

The application-owned resource resolver must load the resource through trusted storage and apply tenant predicates before returning it. The middleware puts that exact `AuthorizationResource` on the handler request using `AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE`, replacing any earlier value. A handler should act on that object rather than resolving a client-selected ID again. This handoff does not stop concurrent persistence changes: when required, enclose resolution, decision, and mutation in a transaction, use suitable locks, or revalidate the resource and authorization in the write transaction.

Mark intentionally shared resources with `AuthorizationResourceScope::GLOBAL`. Global scope skips only the resource-tenant comparison; strict mode still requires trusted caller-tenant context and verified caller membership, and a normal permission or policy grant is still required. Requests without a resource also require strict membership. Their role/permission providers and policies must scope collection or tenant-wide operations to the trusted context. Cross-tenant exceptions require an explicit application policy and clear only the target-tenant veto; they do not bypass caller membership or grant permission.

## Quality and benchmark

```sh
composer install
composer check
composer demo
composer benchmark
```

CI runs PHP 8.1–8.5 on Ubuntu and Windows, package checks, the integration demo, and Code Audit. `benchmarks/run.php` compares per-role and optional batch providers in a fresh PHP process for each 1-, 10-, and 100-role case, performs 500 warmups and 5,000 measured decisions, and reports median/p95 latency and exact permission-provider call counts. The bundled adapters are in memory; this demonstrates call-count reduction and library overhead, not database latency. The peak-memory column is the peak growth over the measured loop with the sample array preallocated; PHP 8.2+ resets the peak first, while on PHP 8.1 it is only an upper bound. It is not a per-request allocation claim.

See [API contracts](docs/API.md), [integration guide](docs/INTEGRATION.md), [architecture](ARCHITECTURE.md), [threat model](THREAT-MODEL.md), [agent guide](docs/AI.md), and [CHANGELOG](CHANGELOG.md).
