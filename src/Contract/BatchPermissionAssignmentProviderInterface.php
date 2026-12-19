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
     * Resolve the exact permission for all supplied effective roles in one provider operation (no per-role query).
     * Return one entry for EVERY supplied role, keyed by `RoleName::$value`; use an empty list when a role has no
     * votes. Include DENY votes; the manager applies deny-overrides across all entries. A missing role, an extra
     * key or a non-iterable entry marks the answer as incomplete and the decision becomes UNAVAILABLE.
     * Coverage detects accidental omissions only; a trusted adapter that returns wrong votes is not detectable.
     * Constrain the lookup with the supplied principal, permission and trusted context.
     *
     * @param list<RoleName> $roles
     * @return array<string, iterable<AuthorizationVote>>
     */
    public function roleVotesForRoles(
        array $roles,
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): array;
}
