# GT-FRAMEWORK-007 — Authorization

> **Retomada**
> - **Feito e provado:** implementação e documentação completas; validações locais passaram em PHP 8.5.13 no Windows.
> - **Decisões:** sem catálogo universal/esquema; deny-overrides; tenant ausente nega; exceção cross-tenant explícita não concede a permissão.
> - **Bloqueio:** nenhum; o remoto estava vazio e o CI matricial ainda depende do push.
> - **Próximo:** registrar o SHA do candidato, publicar para auditoria, confirmar CI e finalizar este relatório; sem tag/release estável.

## Mission scope

Implement the standalone `gouveatech/authorization` package, PHP `>=8.1 <8.6`, MIT, candidate `v0.1.0`. The remote repository was empty when this mission began. No application, database schema, or production product is changed.

## Delivered architecture

The stateless manager evaluates exact individual permissions, role assignments and validated optional role inheritance, gates, and application policies. Any tenant boundary or explicit denial overrides grants; otherwise one explicit grant is required. Missing grants deny. Provider, policy, resolver, and configured audit failures return `UNAVAILABLE`. A cross-tenant policy only clears a tenant veto; normal permission evaluation must still grant.

If either a trusted context or resolved resource identifies a tenant, the other must identify the same tenant. Ownership policies apply to their configured permission even when the resource was not resolved and deny that request. PSR-15 middleware only calls the protected handler after an explicit grant; Authentication and tenant/resource values are resolved from trusted adapters. The package contains no persistence schema, universal roles, decision cache, product rules, or mutable global state.

Public contracts include `AuthorizationManagerInterface`, `RoleAssignmentProviderInterface`, `PermissionAssignmentProviderInterface`, `AuthorizationPolicyInterface`, `CrossTenantAuthorizationInterface`, `AuthorizationAuditHookInterface`, and request/context/resource resolver interfaces. Public types include the principal/reference, permission/role, context/tenant/resource/request, vote/outcome/decision, gates, ownership/tenant policies, safe deny-all providers, Core adapter, Authentication bridge, and PSR-15 middleware. Full contracts are listed in [docs/API.md](../API.md).

## Dependencies

Direct runtime requirements are stable `gouveatech/authentication:^0.1.0` and the PSR HTTP Message/Factory/Server Handler/Server Middleware interfaces (`2.0`, `1.1.0`, `1.0.2`, `1.0.2`). The lock resolved Authentication, Core, Security, and Session at `v0.1.0`. Core's service-provider adapter and Multitenant's typed tenant adapter are optional package integrations; Core and Multitenant are in development requirements for integration tests, and Multitenant is suggested for consumers.

## Local verification

Environment: PHP 8.5.13, Windows. PHP 8.1–8.5 on Ubuntu and Windows is configured in CI; that remote matrix is pending publication.

- `composer validate --strict`: passed.
- PHP lint: passed, 43 PHP files.
- PHPUnit: passed, 28 tests and 58 assertions.
- PHPStan level `max`: passed with no findings.
- `composer audit --locked`: no security vulnerability advisories found.
- Integration demo: passed for direct permission, RBAC/inheritance, gate, owner, tenant boundary, Core, and PSR-15.
- Code Audit 1.1.0 `scan --changed`: 61 files scanned, zero findings.
- `git diff --cached --check`: passed.

## Benchmark methodology and results

`php benchmarks/run.php` starts an isolated PHP process per scenario, warms up 500 decisions, then records 5,000 decisions. Median and p95 use sorted nanosecond samples converted to microseconds. Peak-memory delta is measured after warmup and includes the collected timing-sample array and harness; it is not a per-request allocation measurement. Results are environment-specific and make no comparison claim.

| Roles | Median (µs) | p95 (µs) | Peak delta (KiB) |
|---:|---:|---:|---:|
| 1 | 3.90 | 4.40 | 76.0 |
| 10 | 14.30 | 20.10 | 79.4 |
| 100 | 128.70 | 175.20 | 114.6 |

## Publication and remaining limits

Implementation commit SHA: **pending first commit**. Git metadata audit, push result, and CI result will be recorded after the candidate is published. The implementation is an audit candidate only: no stable tag or Packagist release will be created before Claudinho's independent approval. No PHP 8.1–8.4 runtime was available locally; compatibility there is pending the configured CI matrix. Production deployment is outside this library mission.
