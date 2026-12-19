# Changelog

All notable changes to this package are documented here.

## 0.1.0 candidate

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
- Clarify the tenant-boundary, `isDenied()`, and handler re-resolution limits in the documentation.

This is an audit candidate. It has no stable tag or Packagist release yet.
