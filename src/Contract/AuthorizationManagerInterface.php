<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Decision\AuthorizationDecision;
use GouveaTech\Authorization\Request\AuthorizationRequest;

interface AuthorizationManagerInterface
{
    /** Returns an explicit grant, denial, or unavailable result. Only a grant permits an operation. */
    public function decide(AuthorizationRequest $request): AuthorizationDecision;

    /** Convenience check. Operational failures return false. */
    public function allows(AuthorizationRequest $request): bool;
}
