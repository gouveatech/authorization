<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Role\RoleName;

/**
 * Resolves direct and role permissions for one exact decision. Implementations should read live state,
 * constrain every query by trusted context/tenant, and return DENY for explicit revocations.
 */
interface PermissionAssignmentProviderInterface
{
    /** @return iterable<AuthorizationVote> Votes from individual user permission assignments. */
    public function directVotesFor(
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable;

    /** @return iterable<AuthorizationVote> Votes from this role's assignment of the permission. */
    public function roleVotesFor(
        RoleName $role,
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable;
}
