<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Provider;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;

/** Useful fail-closed adapter for applications that authorize only through gates and policies. */
final class DenyAllRoleAssignmentProvider implements RoleAssignmentProviderInterface
{
    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        return [];
    }
}
