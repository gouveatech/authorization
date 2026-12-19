<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Role\RoleName;

/** Loads roles from trusted storage for each decision; implementations must not trust client-supplied roles. */
interface RoleAssignmentProviderInterface
{
    /** @return iterable<RoleName> */
    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable;
}
