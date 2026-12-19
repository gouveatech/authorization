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
| Cross-tenant access or missing tenant metadata | If either the resolved resource or trusted context has a tenant, the other must have the same tenant; missing or mismatched references deny. Cross-tenant approval requires an explicit application policy for two present, mismatched tenants and does not itself grant the permission. |
| Client-supplied identity, roles, or tenant | Principal is mapped from `AuthenticatedIdentity`; roles come only from the provider; middleware context resolvers must use trusted state. |
| Conflicting gates and policies | All applicable rules are evaluated; deny-overrides is fixed; abstention and missing votes deny. |
| Provider outage or malformed data | Exceptions, invalid role values, invalid votes, and invalid hierarchy fail to `UNAVAILABLE`; only a grant is allowed. HTTP middleware responds 503 without exception details. |
| Stale permissions | The manager has no decision cache and calls providers for each decision. Provider-side caches require explicit, tested revocation invalidation. |
| Cyclic role inheritance | Role hierarchy validates the full graph and rejects cycles before evaluation. |
| Fiber, worker, or request contamination | No static/current-user state, global registry, or cached request. All decision inputs are explicit; a shared manager is immutable. |
| Sensitive data leaks | Requests, resources, and context reject serialization. The optional audit event omits identities, tenant IDs, resource IDs, request objects, and exception contents. HTTP errors are generic and `no-store`. |
| Resource exhaustion via assignment graphs | Role hierarchy and effective role expansion are bounded to 512 roles. Permission names, role names, context values, and identifiers have bounded formats and lengths. |

## Residual risks and consumer responsibilities

- A consumer can still pass an incorrectly loaded resource, untrusted context, or permissive provider. Authorization cannot inspect whether the application's database query actually included a tenant predicate.
- A consumer's role/permission cache may be stale unless it invalidates on revocation. No cache is supplied here.
- The application must place Authentication middleware before authorization middleware on protected routes and protect unsafe routes from CSRF where applicable.
- Audit hooks are application code. Their failure turns a grant into `UNAVAILABLE`; the consumer must deliver logs to a restricted sink without attaching request objects or secrets.
- Permission assignments are not transactionally locked by this library. Consumers with concurrent policy changes must implement atomic storage semantics appropriate to their operation.
- This candidate does not include OAuth, API keys, ACL schema, permission administration UI, or product-specific billing/plan rules.

## Security checks

The PHPUnit suite covers denial precedence, IDOR ownership, tenant mismatch and missing context, explicit cross-tenant policy, malformed/provider failures, role cycles, revocation, redacted audit, middleware responses, and Fiber interleaving. Run `composer check`; the CI matrix also runs PHP 8.1–8.5 on Ubuntu and Windows.
