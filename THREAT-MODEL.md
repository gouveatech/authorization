# Threat model

## Assets

- Domain resources and tenant-owned data.
- Permission and role assignments maintained by the application.
- Authenticated principal identity and context.
- Authorization outcomes and operational audit metadata.

## Trust boundaries

- Authentication supplies an immutable identity after its own request revalidation. Authorization does not prove that identity itself.
- The application supplies trusted context and a resource already loaded from authoritative storage.
- Role/permission providers are trusted adapters, but their failures and malformed outputs are treated as unavailable and never grant.
- Request headers, route parameters, form fields, queue payloads, and serialized tenant hints are untrusted until resolved by application code.

## Threats and controls

| Threat | Control |
|---|---|
| Vertical privilege escalation | No built-in superuser role; direct/role grants are provider-backed; every explicit DENY overrides every grant. |
| Horizontal escalation and IDOR | Policies receive a loaded resource; owner rules compare a complete principal reference; resource lookup remains tenant-aware and application-owned. |
| Cross-tenant access or missing tenant metadata | The manager requires an explicit tenant mode. In strict mode, every request requires trusted context tenant and current principal membership, including resource-less and global-resource requests. Tenant-scoped resource context/target mismatches deny. Global scope skips only target comparison. Cross-tenant approval requires explicit application policy and does not itself grant permission or bypass caller membership. |
| Client-supplied identity, roles, or tenant | Principal is mapped from `AuthenticatedIdentity`; roles come only from the provider; middleware context resolvers must use trusted state. |
| Conflicting gates and policies | All applicable rules are evaluated; deny-overrides is fixed; abstention and missing votes deny. |
| Provider outage or malformed data | Exceptions, invalid role values, invalid votes, and invalid hierarchy fail to `UNAVAILABLE`; only a grant is allowed. HTTP middleware responds 503 without exception details. |
| Stale permissions | The manager has no decision cache and calls providers for each decision. Provider-side caches require explicit, tested revocation invalidation. |
| Cyclic role inheritance | Role hierarchy validates the full graph and rejects cycles before evaluation. |
| Fiber, worker, or request contamination | No static/current-user state, global registry, or cached request. All decision inputs are explicit; a shared manager is immutable. |
| Sensitive data leaks | Requests, resources, context, principals, owner references, and decisions reject serialization and unserialization. Constructors that receive identities, tenant IDs, or context attributes are `#[\SensitiveParameter]`, so stack traces do not carry them (PHP 8.2+). The optional audit event omits identities, tenant IDs, resource IDs, request objects, and exception contents; it names only the failing exception class. HTTP errors are generic and `no-store`. |
| Forged value objects through `unserialize()` | A crafted payload cannot create a `GRANTED` decision, an unvalidated request/context/resource/principal, or an invalid role, permission, or tenant reference: blocked types throw, and the three opaque names re-run constructor validation when restored. |
| Unbounded provider output | At most 512 role assignments, 512 effective roles, and 1,024 combined permission/policy votes per decision are read; anything larger is `UNAVAILABLE`, never truncated into a grant. |
| Manager failure at the HTTP edge | The middleware wraps the manager call as well as the resolver: any `Throwable` becomes a generic 503 and the handler is not called. |
| Resource exhaustion via assignment graphs | Role hierarchy, assigned roles, and effective role expansion are bounded to 512 roles; all permission and policy votes of one decision share a 1,024-vote budget. Permission names, role names, context values, and identifiers have bounded formats and lengths. |

## Residual risks and consumer responsibilities

- A consumer can still pass an incorrectly loaded resource, untrusted context, or permissive provider. Authorization cannot inspect whether the application's database query actually included a tenant predicate.
- A consumer's role/permission cache may be stale unless it invalidates on revocation. No cache is supplied here.
- The application must place Authentication middleware before authorization middleware on protected routes and protect unsafe routes from CSRF where applicable.
- Audit hooks are application code. Their failure turns a grant into `UNAVAILABLE`; the consumer must deliver logs to a restricted sink without attaching request objects or secrets.
- Permission assignments are not transactionally locked by this library. Consumers with concurrent policy changes must implement atomic storage semantics appropriate to their operation.
- **Single-tenant mode is an application assertion.** `SINGLE_TENANT` intentionally does not call a membership provider, and the constructor refuses one so that a configured provider can never be silently ignored. A multitenant consumer must choose strict mode and supply both a trusted tenant context and authoritative membership adapter.
- **Resource-less operations have no target object boundary.** Strict mode still proves caller membership in the context tenant. Collection providers and policies must scope their operation to that trusted tenant. For intentionally shared objects, explicit global scope skips only the target comparison and still requires strict membership and permission.
- **Authorized-resource handoff does not eliminate TOCTOU.** Middleware replaces untrusted/stale request attributes with the exact authorized resource object. It cannot freeze or lock underlying persistence. A concurrent ownership, tenant or status change may make an object stale. Consumers must use a transaction covering lookup, decision and mutation, appropriate locks, or revalidation in the write transaction where required.
- **Only `isGranted()` is a positive predicate.** The ambiguous `isDenied()` method was removed from this unreleased candidate; inspect the explicit `outcome` enum to distinguish `DENIED` and `UNAVAILABLE`.
- **HTTP response ownership follows middleware order.** Authorization's missing-identity path delegates to a required responder: session apps can redirect without a fictitious challenge, and HTTP-auth apps can emit 401 with a configured real challenge. If an upstream Authentication middleware ends the chain first, Authorization cannot change that response. The currently inspected Authentication middleware emits its own 401 without `WWW-Authenticate`; changing that separate package is outside this mission's repository scope and remains an integration issue to resolve before a standards-compliant full session-auth chain can be claimed.
- This candidate does not include OAuth, API keys, ACL schema, permission administration UI, or product-specific billing/plan rules.

## Security checks

The PHPUnit suite covers denial precedence, IDOR ownership, strict tenant context and membership, resource-less and global checks, explicit cross-tenant policy, malformed/provider failures, batch resolution, role cycles, revocation, redacted audit, exact middleware resource handoff, HTTP responders, and Fiber interleaving. `tests/Adversarial` includes forged values, endless provider streams, provider failure after a grant, spoofed identity attributes, a real Authentication-to-Authorization pipeline, and stack-trace redaction. Run `composer check`; the CI matrix runs PHP 8.1–8.5 on Ubuntu and Windows.
