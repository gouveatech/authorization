<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Context\TenantReference;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;

/** Verifies current membership from authoritative application state; a context tenant ID alone is not proof.
 * Return false for a known non-member and throw when membership cannot be determined; failures become UNAVAILABLE.
 */
interface TenantMembershipProviderInterface
{
    public function belongsTo(AuthorizationPrincipal $principal, TenantReference $tenant): bool;
}
