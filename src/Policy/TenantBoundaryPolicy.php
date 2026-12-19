<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Policy;

use GouveaTech\Authorization\Contract\AuthorizationPolicyInterface;
use GouveaTech\Authorization\Contract\CrossTenantAuthorizationInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Request\AuthorizationResourceScope;

/**
 * Mandatory target-tenant veto for tenant-scoped resources. Global resources skip target comparison; a
 * tenant mismatch denies unless an application-owned cross-tenant policy explicitly approves the request.
 */
final class TenantBoundaryPolicy implements AuthorizationPolicyInterface
{
    private CrossTenantAuthorizationInterface $crossTenantAuthorization;

    public function __construct(?CrossTenantAuthorizationInterface $crossTenantAuthorization = null)
    {
        $this->crossTenantAuthorization = $crossTenantAuthorization ?? new DenyCrossTenantAuthorization();
    }

    public function name(): string
    {
        return 'tenant_boundary';
    }

    public function supports(AuthorizationRequest $request): bool
    {
        return $request->resource !== null
            && $request->resource->scope === AuthorizationResourceScope::TENANT_SCOPED
            && ($request->resource->tenant !== null || $request->context->tenant !== null);
    }

    public function vote(AuthorizationRequest $request): AuthorizationVote
    {
        if ($request->resource === null
            || $request->resource->scope === AuthorizationResourceScope::GLOBAL
        ) {
            return AuthorizationVote::ABSTAIN;
        }

        $resourceTenant = $request->resource->tenant;
        $actorTenant = $request->context->tenant;
        if ($resourceTenant === null || $actorTenant === null) {
            return AuthorizationVote::DENY;
        }
        if ($actorTenant->equals($resourceTenant)) {
            return AuthorizationVote::ABSTAIN;
        }

        return $this->crossTenantAuthorization->allows($request)
            ? AuthorizationVote::ABSTAIN
            : AuthorizationVote::DENY;
    }
}
