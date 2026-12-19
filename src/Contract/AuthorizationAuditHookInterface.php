<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Audit\AuthorizationAuditEvent;

/** Optional audit sink. The event deliberately excludes principal IDs, tenant IDs and resource IDs. */
interface AuthorizationAuditHookInterface
{
    public function record(AuthorizationAuditEvent $event): void;
}
