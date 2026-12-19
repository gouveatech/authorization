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
| Cross-tenant access or missing tenant metadata | For a request with a resource, if either the resolved resource or trusted context has a tenant, the other must have the same tenant; missing or mismatched references deny. Cross-tenant approval requires an explicit application policy for two present, mismatched tenants and does not itself grant the permission. |
| Client-supplied identity, roles, or tenant | Principal is mapped from `AuthenticatedIdentity`; roles come only from the provider; middleware context resolvers must use trusted state. |
| Conflicting gates and policies | All applicable rules are evaluated; deny-overrides is fixed; abstention and missing votes deny. |
| Provider outage or malformed data | Exceptions, invalid role values, invalid votes, and invalid hierarchy fail to `UNAVAILABLE`; only a grant is allowed. HTTP middleware responds 503 without exception details. |
| Stale permissions | The manager has no decision cache and calls providers for each decision. Provider-side caches require explicit, tested revocation invalidation. |
| Cyclic role inheritance | Role hierarchy validates the full graph and rejects cycles before evaluation. |
| Fiber, worker, or request contamination | No static/current-user state, global registry, or cached request. All decision inputs are explicit; a shared manager is immutable. |
| Sensitive data leaks | Requests, resources, context, principals, owner references, and decisions reject serialization and unserialization. Constructors that receive identities, tenant IDs, or context attributes are `#[\SensitiveParameter]`, so stack traces do not carry them (PHP 8.2+). The optional audit event omits identities, tenant IDs, resource IDs, request objects, and exception contents; it names only the failing exception class. HTTP errors are generic and `no-store`. |
| Forged value objects through `unserialize()` | A crafted payload cannot create a `GRANTED` decision, an unvalidated request/context/resource/principal, or an invalid role, permission, or tenant reference: blocked types throw, and the three opaque names re-run constructor validation when restored. |
| Unbounded provider output | At most 512 role assignments, 512 effective roles, and 1,024 votes per provider call are read; anything larger is `UNAVAILABLE`, never truncated into a grant. |
| Manager failure at the HTTP edge | The middleware wraps the manager call as well as the resolver: any `Throwable` becomes a generic 503 and the handler is not called. |
| Resource exhaustion via assignment graphs | Role hierarchy, assigned roles, and effective role expansion are bounded to 512 roles; vote streams to 1,024 per call. Permission names, role names, context values, and identifiers have bounded formats and lengths. |

## Residual risks and consumer responsibilities

- A consumer can still pass an incorrectly loaded resource, untrusted context, or permissive provider. Authorization cannot inspect whether the application's database query actually included a tenant predicate.
- A consumer's role/permission cache may be stale unless it invalidates on revocation. No cache is supplied here.
- The application must place Authentication middleware before authorization middleware on protected routes and protect unsafe routes from CSRF where applicable.
- Audit hooks are application code. Their failure turns a grant into `UNAVAILABLE`; the consumer must deliver logs to a restricted sink without attaching request objects or secrets.
- Permission assignments are not transactionally locked by this library. Consumers with concurrent policy changes must implement atomic storage semantics appropriate to their operation.
- **No tenant on either side is not a violation.** When both the context and the resource carry no tenant, the tenant boundary does not run (single-tenant applications are legitimate). A multi-tenant consumer whose resolver silently returns no tenant, and whose loaded resource has no tenant field, therefore gets no isolation from this package. Multi-tenant applications must always resolve a tenant and fail their own resolver closed.
- **Requests without a resource are not tenant-checked.** The boundary compares a resource tenant with the context tenant. For collection-level permissions (for example listing), providers and policies must scope by `AuthorizationContext::$tenant` themselves.
- **Principal-to-tenant membership is not verified here.** The principal carries no tenant. The context resolver must establish, from trusted state, that the authenticated principal belongs to the tenant it places in the context. `PrincipalReference` excludes the tenant, so a cross-tenant exception approved by the application should not be combined with ownership rules when identifiers repeat across tenants.
- **Authorized resource is not forwarded.** The middleware authorizes the resource its resolver loaded but passes the original request to the handler. A handler that re-reads the resource, or reads a different identifier from the body, can diverge from what was authorized (TOCTOU / confused deputy). Handlers must act on the same trusted lookup or re-authorize.
- **Only `isGranted()` is a positive result.** `isDenied()` is false for `UNAVAILABLE`; code that proceeds unless `isDenied()` would fail open. Use `allows()` or `isGranted()`.
- The middleware's 401 carries no `WWW-Authenticate` challenge, because the package does not know the scheme; applications that need RFC 9110 challenges add them in the Authentication layer.
- This candidate does not include OAuth, API keys, ACL schema, permission administration UI, or product-specific billing/plan rules.

## Security checks

The PHPUnit suite covers denial precedence, IDOR ownership, tenant mismatch and missing context, explicit cross-tenant policy, malformed/provider failures, role cycles, revocation, redacted audit, middleware responses, and Fiber interleaving. `tests/Adversarial` adds the independent re-audit cases: forged serialized values, endless provider streams, lazy-provider failure after a grant, tenant matrix, spoofed identity attributes, a real Authentication-to-Authorization pipeline, and stack-trace redaction. Run `composer check`; the CI matrix also runs PHP 8.1–8.5 on Ubuntu and Windows.
