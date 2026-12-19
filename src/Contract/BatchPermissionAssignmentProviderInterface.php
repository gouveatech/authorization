<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Role\RoleName;

/** Optional role-permission batch port. Implement this alongside PermissionAssignmentProviderInterface. */
interface BatchPermissionAssignmentProviderInterface
{
    /**
     * Resolve the exact permission for all supplied effective roles in one provider operation.
     * Return every applicable vote across the complete role set, including DENY votes; the manager applies
     * the same deny-overrides rule as it does to per-role results. Implementations must constrain the lookup
     * using the supplied principal, permission and trusted context.
     *
     * @param list<RoleName> $roles
     * @return iterable<AuthorizationVote>
     */
    public function roleVotesForRoles(
        array $roles,
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable;
}
