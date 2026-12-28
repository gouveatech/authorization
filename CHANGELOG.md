# Changelog

All notable changes to this package are documented here.

## 0.2.2 — 2026-12-28

- Composer requirements now accept the source-available releases of the GouveaTech libraries: `gouveatech/authentication` ^0.1.1 || ^0.2.1.
  Without this, this package could not be installed together with their newer versions.
- `LICENSE` now names this release among the versions it applies to. The license terms are unchanged.
- PHP code, APIs and behavior are unchanged.

## 0.2.1 — 2026-12-28

- Fixes the distributed demo autoloader lookup when Authorization is installed by Composer; adds a regression that executes the demo from an installed-package layout.
- Keeps the `0.2.0` source-available license terms; the runtime Authorization API and dependencies are unchanged.

## 0.2.0 — 2026-12-28

- Applies the source-available terms combining MIT, Commons Clause 1.0 and GouveaTech Commercial Integration and Attribution Addendum 1.0.
- Explicitly permits integration into independently functional commercial products and paid SaaS; selling Authorization itself or a substantially equivalent derivative remains restricted.
- Preserves the published `v0.1.0` under the MIT terms distributed with that version.
- No runtime code, public API, dependency, PHP requirement or behavior changed.

## [0.1.0] - 2026-12-19

- Requires `gouveatech/authentication` `^0.1.1` for the corrected HTTP authentication-failure behavior.

- Add typed principal, permission, role, context, resource, vote, and decision contracts.
- Add direct and role permission provider ports, validated role inheritance, gates, composable policies, and ownership checks.
- Add deny-by-default evaluation with deny-overrides precedence and explicit unavailable outcomes.
- Add mandatory tenant-boundary checks, optional explicit cross-tenant authorization, and Multitenant ID adaptation.
- Add Authentication identity bridge, Core service provider, audit hook, and PSR-15 middleware.
- Add synthetic examples, security-focused tests, PHP 8.1–8.5 CI, and reproducible decision benchmarks.

Independent re-audit (GT-FRAMEWORK-007-REAUDIT-001) corrections, before any release:

- Block serialization and unserialization of decisions, requests, contexts, resources, principals, and owner references; role, permission, and tenant names revalidate on restore.
- Bound assigned roles (512) and votes per provider call (1,024); excess becomes `UNAVAILABLE`.
- Catch manager failures in the PSR-15 middleware and answer a generic 503.
- Mark context attributes and correlation ID `#[\SensitiveParameter]`; cap integer tenant IDs at 128 digits like Multitenant.
- Add the failing exception class (never message or trace) to the audit event as `failureType`.
- Role expansion no longer revalidates every role or shifts the queue; 100-role decisions are about 30% faster in the bundled benchmark.
- Clarify the tenant-boundary and handler re-resolution limits in the documentation.

GT-FRAMEWORK-007-FIX-001 hardening:

- Require an explicit single-tenant or strict-multitenant mode. Strict mode requires trusted tenant context and an authoritative principal-membership provider for all requests.
- Add explicit global-resource scope and retain tenant-boundary checks for tenant-owned resources and explicit cross-tenant policy.
- Forward the exact resource authorized as a middleware request attribute, replacing any preexisting value; document persistence concurrency and TOCTOU limits.
- Remove the ambiguous `AuthorizationDecision::isDenied()` predicate; preserve explicit outcome and unavailable inspection.
- Require an authentication-failure responder; provide a session redirect and an explicit configured HTTP challenge responder.
- Add an optional batch permission-provider port while retaining per-role providers; apply a combined 1,024-vote bound per decision.
- Add strict tenant, resource handoff, HTTP response, batch provider, malformed output and provider failure adversarial coverage.
- Compare per-role and batch provider calls in isolated, reproducible benchmarks.

Final independent audit (GT-FRAMEWORK-007-REAUDIT-002) corrections:

- Refuse a tenant membership provider in `SINGLE_TENANT` mode instead of silently ignoring it.
- Tally votes with two flags and one counter instead of a vote list: same decisions and limits, about 10% faster at 10 and 100 roles in the bundled benchmark.
- Benchmark peak-memory column now preallocates its samples, so it no longer reports the harness's own array as decision memory.
- Correct the threat model: the 1,024-vote bound is shared by all sources of one decision, not applied per call.

Final check (GT-FRAMEWORK-007-FINAL-CHECK):

- Batch contract now returns one entry per requested role keyed by role name; omitted, extra or non-iterable entries make the decision `UNAVAILABLE`, so an accidentally incomplete answer can no longer look like "no votes". Resolution stays one provider call.
