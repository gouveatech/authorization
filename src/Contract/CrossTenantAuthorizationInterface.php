<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Request\AuthorizationRequest;

/** Application-owned policy for exceptional cross-tenant access, such as a verified platform administrator. */
interface CrossTenantAuthorizationInterface
{
    /** The default is denial. Return true only after applying the application's explicit administrative policy. */
    public function allows(AuthorizationRequest $request): bool;
}
