<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Policy;

use GouveaTech\Authorization\Contract\CrossTenantAuthorizationInterface;
use GouveaTech\Authorization\Request\AuthorizationRequest;

/** Default fail-closed cross-tenant decision. */
final class DenyCrossTenantAuthorization implements CrossTenantAuthorizationInterface
{
    public function allows(AuthorizationRequest $request): bool
    {
        return false;
    }
}
