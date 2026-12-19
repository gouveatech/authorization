# GT-FRAMEWORK-007-REAUDIT-001 — Independent re-audit of `gouveatech/authorization`

> **Retomada**
> - **Feito e provado:** auditoria independente concluída; 7 defeitos corrigidos em `f7c7096`; CI 11/11 verde nesse SHA; instalação como consumidor externo validada.
> - **Decisões:** nenhuma tag, release ou Packagist nesta missão; limitações comprovadas documentadas, não mascaradas.
> - **Bloqueio:** nenhum.
> - **Próximo:** decisão do proprietário sobre a tag `v0.1.0` (veredito: APROVADO).

## Scope and method

Reviewed commit `daed2b6957fa0dde474774aa979a8c66df9ad387` (implementation) and `f0ab6ee733accdc6267daa42959153546fa6c737` (report) of `gouveatech/authorization`, candidate `v0.1.0`. Read all 1,226 lines of `src/`, the threat model, the 28 original tests, the benchmark and the CI workflow, and the real contracts of Authentication (`AuthenticatedIdentity`, `AuthenticationMiddleware`), Multitenant (`TenantId`), Core (`Container`) and the HTTP stack. The implementer's tests and conclusions were not taken as proof: every suspicion was turned into a test that was run against the unmodified code first, and only failing tests were treated as defects.

Governance: reservation taken with `gt_governanca.py inicio` (mission `GT-FRAMEWORK-007-REAUDIT-001`) and released at the end. No tag, release or Packagist publication was created.

## Verdict

**APROVADO para o release `v0.1.0`**, on the corrected SHA `f7c7096` (or any later commit that keeps CI green). The original implementation was **not** approvable as submitted: it carried one integrity defect (forgeable `GRANTED` decision through `unserialize`) and six smaller defects, all corrected below. The core decision logic itself held up under every adversarial case: deny by default, deny-overrides, tenant veto first, `UNAVAILABLE` never promoted to a grant.

## Defects found and corrected

All are fixed in [`f7c7096`](https://github.com/gouveatech/authorization/commit/f7c7096d0b9b1ed1a39e99097743eaa8e58e522b), each with a regression test that failed before the fix.

| # | Severity | Defect | Proof before the fix | Fix |
|---|---|---|---|---|
| 1 | Medium (integrity) | `AuthorizationDecision` could be created in the `GRANTED` state with `unserialize()`, bypassing its private constructor. `AuthorizationRequest`, `AuthorizationContext` and `AuthorizationResource` blocked `__serialize` but not `__unserialize`, so a crafted payload also produced unvalidated instances; principal, owner reference and tenant reference had no protection at all. | Crafted `O:…AuthorizationDecision` blob returned a granted decision; 7 of 7 guarded classes were instantiated without validation. | Decisions, requests, contexts, resources, principals and owner references now throw on both `serialize` and `unserialize`. `RoleName`, `PermissionName` and `TenantReference` serialize safely and re-run constructor validation on restore. |
| 2 | Low–Medium (DoS) | Provider output was consumed without a bound. An endless role stream or vote stream never terminated, although the threat model claimed assignment growth was bounded. | Generator of 200,000 duplicate roles and of 200,000 votes was fully consumed. | At most 512 assigned roles and 1,024 votes per provider call; excess is `UNAVAILABLE`, never a truncated grant. |
| 3 | Low (availability / info) | `AuthorizationMiddleware` guarded the resolver but not the manager call. A custom `AuthorizationManagerInterface` that threw let the exception escape the middleware (handler not reached, but the error and its message went to whatever sits above). | Manager throwing `RuntimeException('database password=…')` propagated. | Manager call wrapped; any `Throwable` becomes a generic 503 without details. |
| 4 | Low (confidentiality) | `AuthorizationContext::__construct` did not mark `$attributes` and `$correlationId` as `#[\SensitiveParameter]`, so a validation failure put the attribute values into `Exception::getTrace()`. | Trace frame args contained the rejected attribute value. | Both parameters are now sensitive (effective from PHP 8.2; the test skips on 8.1). |
| 5 | Low (consistency) | `TenantReference` accepted integer IDs of any length, while Multitenant caps them at 128 digits. | 129-digit ID accepted. | Capped at 128, same as `TenantId`. |
| 6 | Low (observability) | Every provider, policy or resolver exception was swallowed into `authorization_provider_failure`. An operator could not tell what failed, and the threat model forbade logging messages. | Audit event carried no cause. | `AuthorizationAuditEvent::$failureType` carries the exception **class name only** (new optional trailing argument, backward compatible); never message or trace. |
| 7 | Low (documentation) | Docs said the manager "always applies" the tenant boundary when a resource exists. It does not run when neither the context nor the resource carries a tenant. | Characterised by `testNoTenantOnEitherSideIsNotATenantViolation`. | Documentation corrected; see limitations. Behaviour kept: single-tenant applications are legitimate. |

Performance (not a defect): see below.

## Adversarial tests

`tests/Adversarial/AdversarialAuthorizationTest.php`: 36 methods, 54 test cases with data sets (suite total 82 tests, 165 assertions, up from 28 and 58). Each test pins one identified risk; none exists only to raise the count. Areas that the original 28 did not exercise:

- **Integrity:** forged serialized decision; crafted payloads for 7 value classes; validated round-trip and forged payloads for role, permission and tenant names; stack-trace redaction.
- **Provider behaviour:** grant yielded before a lazy provider throws (must be `UNAVAILABLE`); grant/deny in either order; role deny overriding a direct grant; parent-role deny reaching a child; inheritance direction (child to parent only); five kinds of malformed votes from both the direct and the role source; a bare string as a role; endless role and vote streams; 513 effective roles; 100-deep chains, diamonds, self and indirect cycles.
- **Gates and policies:** gate returning `true`, `1`, `'grant'` or `null` never grants; invalid policy name rejected only when the policy applies; non-policy objects rejected; ownership across subject, context, case and trailing space; permission revocation beating ownership.
- **Tenant isolation:** six-case matrix (same, different, case differs, integer vs text, context only, resource only); an always-true cross-tenant exception alone gives `default_deny`; a throwing cross-tenant resolver gives `UNAVAILABLE`; a cross-tenant approval does not override an explicit denial or a gate grant; the boundary runs before any provider is consulted; Multitenant `TenantId` adapter keeps integer 5 and text "5" distinct.
- **Concurrency:** three Fibers interleaved at both provider suspension points with a shared manager, different principals and contexts, resumed in reverse order.
- **Audit:** denied and unavailable outcomes audited without identifiers; an audit sink throwing `TypeError` turns any outcome into `UNAVAILABLE`; failure class recorded, message absent.
- **PSR-15 and integration:** spoofed identity attribute (string, array, `stdClass`, `true`) gives 401; client headers, query, body and cookies never establish identity; resolver `TypeError` gives a sanitized 503; **real `AuthenticationMiddleware` → `AuthorizationMiddleware` pipeline** with the real Core `Container` and a stubbed authentication service: grant reaches the handler, denial gives 403 without reaching it, anonymous gives 401 at the first layer.

## Integration results

| Integration | Result |
|---|---|
| Authentication v0.1.0 (`AuthenticatedIdentity`, `AuthenticationMiddleware`) | Real middleware chained with authorization; only a genuine identity instance starts a check. |
| Multitenant v0.1.0 (`TenantId`) | Adapter exercised with integer, numeric string and text IDs. |
| Core v0.1.0 (`Container`) | Service provider registers the manager (existing test) and the container feeds the real Authentication middleware. |
| HTTP v0.1.0 / Nyholm PSR-7 | PSR-15 behaviour verified with real PSR-17 factories. Security and Session load as Authentication dependencies. |
| External consumer install | Fresh clone of GitHub `main` at `f7c7096`, `composer update` in an empty project requiring `dev-main` plus Multitenant and Nyholm. Dependencies resolved from Packagist (Authentication `v0.1.0`), runtime script decided `denied default_deny`, serializing a decision threw. `composer audit`: no advisories. |

## CI

Run [50533810221](https://github.com/gouveatech/authorization/actions/runs/50533810221) on `f7c7096`: **11/11 jobs green** — PHP 8.1, 8.2, 8.3, 8.4, 8.5 on `ubuntu-latest` and `windows-latest`, plus the Code Audit and Git-metadata job. No PHP 8.1–8.4 runtime exists locally; those versions are proven by CI only.

## Local verification

PHP 8.5.13 on Windows: `composer validate --strict` valid; lint 44 files; PHPUnit 82 tests, 165 assertions; PHPStan level `max` no errors (no ignores or baseline added); `composer audit --locked` no advisories; demo passes. Code Audit `scan --changed`: 19 files, 0 findings; `scan . --fail-on low`: 62 files, 0 findings; `git-meta --range origin/main..HEAD` with the git-guard policy: 0 findings; `git diff --check` clean.

## Performance

Methodology review: the bundled benchmark isolates each scenario in its own process, warms up 500 decisions and records 5,000. It is sound for what it measures, with three limits that stay documented: the provider returns a constant pre-built array (no I/O), only the "grant by last role" path is timed, and the memory column includes the timing-sample array. Absolute numbers are machine-specific.

Growth: time is linear in the number of effective roles, about 1.25 µs per role before the change and 0.8 µs after, the cost being one `roleVotesFor()` call and one vote check per role. Two avoidable costs were found in role expansion and removed: `array_shift` on a growing queue (quadratic) and a fresh `RoleName` regex validation for every role on every decision. Parents are now validated once at hierarchy construction and the queue is traversed by index. Same machine, two runs before and three after:

| Roles | Median before (µs) | Median after (µs) | p95 before | p95 after |
|---:|---:|---:|---:|---:|
| 1 | 3.9–4.2 | 3.5–3.6 | 4.7–9.0 | 3.8–4.3 |
| 10 | 14.1–14.4 | 11.1–11.4 | 15.3–21.1 | 12.1–15.8 |
| 100 | 125.0–126.5 | 83.3–85.2 | 174.9–184.1 | 105.7–141.7 |

That is about 32% faster at 100 roles and 21% at 10. Peak-memory delta rose slightly (76.0 to 89.3 KiB at 1 role, 114.6 to 128.0 at 100) because parent `RoleName` objects are now kept; this is harness-inclusive and not per-request allocation.

Not changed on purpose: the manager still calls the permission provider once per effective role. That is the only per-request cost that scales with real I/O (one query per role in a naive adapter) and it is a contract of `PermissionAssignmentProviderInterface`; changing it would be a new batching API, outside this mission. Consumers should serve `roleVotesFor()` from one preloaded query. Votes are also not short-circuited on the first denial, so a failing provider after a denial still yields `UNAVAILABLE`; that keeps outcomes independent of provider order.

**No comparison with Laravel or Symfony is made or implied**: no benchmark of comparable scope was run.

## Proven limitations (documented, not defects)

1. **No tenant on either side means no tenant check.** A multi-tenant consumer whose resolver returns no tenant and whose resource has no tenant field gets no isolation from the package. Correct for single-tenant use; multi-tenant resolvers must fail closed on their own.
2. **Requests without a resource are not tenant-checked.** Collection-level permissions must be scoped by `AuthorizationContext::$tenant` inside providers and policies.
3. **Principal-to-tenant membership is not verified.** The principal has no tenant; the context resolver must establish membership from trusted state. `PrincipalReference` excludes the tenant, so combining an application-approved cross-tenant exception with ownership rules is unsafe when identifiers repeat across tenants.
4. **The authorized resource is not handed to the handler.** A handler that re-reads the resource, or reads another identifier from the body, can diverge from what was authorized (TOCTOU, confused deputy). Consumer responsibility.
5. **`isDenied()` is false for `UNAVAILABLE`.** Code that proceeds unless `isDenied()` fails open. Only `isGranted()` and `allows()` are safe; the docs and the agent guide now say so. Removing `isDenied()` would break the public API and was not done.
6. **The 401 carries no `WWW-Authenticate` challenge**, because the package does not know the scheme.
7. **An audit sink failure turns any outcome into `UNAVAILABLE`** (already documented): a failing sink is an availability dependency.
8. **Provider caches and assignment atomicity** stay with the consumer, as already documented.

## Closure

Corrections are in `main` at `f7c7096`. This report is committed after it; a documentation-only commit changes no code. Reservation released with `gt_governanca.py liberar`. Awaiting the owner's decision to tag `v0.1.0`.
