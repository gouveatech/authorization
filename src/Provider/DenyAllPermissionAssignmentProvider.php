<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Provider;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Role\RoleName;

/** Fail-closed adapter; it never grants a permission implicitly. */
final class DenyAllPermissionAssignmentProvider implements PermissionAssignmentProviderInterface
{
    public function directVotesFor(
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        return [AuthorizationVote::ABSTAIN];
    }

    public function roleVotesFor(
        RoleName $role,
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        return [AuthorizationVote::ABSTAIN];
    }
}
