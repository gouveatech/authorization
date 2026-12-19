# GouveaTech Authorization

Fail-closed authorization for the GouveaTech PHP Framework: individual permissions, role-based assignments, composable policies and gates, resource ownership, tenant boundaries, and PSR-15 route middleware.

- PHP `>=8.1 <8.6`; Composer and PSR-4.
- Uses the immutable identity from `gouveatech/authentication` `^0.1.0`; it never treats identity as proof of permission.
- No database schema, persistence adapter, universal role catalog, or mutable current-user state.
- Optional Core service-provider bridge and optional Multitenant ID adapter.
- MIT license. `0.1.0` is a candidate pending independent audit; no tag or Packagist release is part of this mission.

## Install

```sh
composer require gouveatech/authorization:^0.1.0
```

The runtime dependencies are stable Packagist packages: `gouveatech/authentication:^0.1.0` and the PSR-7/17/15 interfaces. The Core service-provider bridge and Multitenant tenant-ID adapter are optional integrations; both are exercised by the development suite, and Multitenant is installed by consumers only when they use its typed tenant IDs.

## Decision model

The application implements `RoleAssignmentProviderInterface` and `PermissionAssignmentProviderInterface` against its own storage. Every call receives an `AuthorizationPrincipal`, an exact `PermissionName`, and trusted `AuthorizationContext`; the package does not query a database or cache assignments. `AuthorizationPrincipal` is created from Authentication's `AuthenticatedIdentity` and contains no roles or permission claims.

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
    // DENIED and UNAVAILABLE are both closed. HTTP middleware maps them to 403 and 503.
    throw new RuntimeException('Invoice access was denied.');
}
```

The full runnable demo shows direct grants, role grants and inheritance, a gate, ownership, tenant isolation, Core registration, and a PSR-15 route: `php examples/demo.php`.

## HTTP middleware

Create one middleware instance for each protected route and its permission. It reads the identity attribute written by `AuthenticationMiddleware`, calls trusted context/resource resolvers, and invokes the handler only after an explicit grant. It returns generic `401`, `403`, or `503` responses with `Cache-Control: no-store`.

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
);

// Attach $middleware to the protected HTTP route: $route->middleware($middleware).
```

The application-owned resource resolver must load the resource through trusted storage and apply tenant predicates before returning it. Never authorize an object based only on an ID from a URL, header, or form.

## Quality and benchmark

```sh
composer install
composer check
composer demo
composer benchmark
```

CI runs PHP 8.1–8.5 on Ubuntu and Windows, package checks, the integration demo, and Code Audit. `benchmarks/run.php` uses a fresh PHP process for each 1-, 10-, and 100-role case, performs 500 warmups and 5,000 measured decisions, and reports median and p95 latency. Peak-memory delta includes the sample array and benchmark harness; it is not a per-request allocation claim.

See [API contracts](docs/API.md), [integration guide](docs/INTEGRATION.md), [architecture](ARCHITECTURE.md), [threat model](THREAT-MODEL.md), [agent guide](docs/AI.md), and [CHANGELOG](CHANGELOG.md).
