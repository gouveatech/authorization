<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Audit;

use GouveaTech\Authorization\Decision\AuthorizationOutcome;
use GouveaTech\Authorization\Permission\PermissionName;
use Throwable;

/** Redacted audit event. It contains no principal, tenant, resource identifier, exception, or request object. */
final class AuthorizationAuditEvent
{
    /**
     * @param list<string> $ruleNames
     * @param class-string<Throwable>|null $failureType Class name only of the provider/policy failure that made the
     *        decision UNAVAILABLE. Messages and traces are never exposed.
     */
    public function __construct(
        public readonly PermissionName $permission,
        public readonly AuthorizationOutcome $outcome,
        public readonly string $reasonCode,
        public readonly ?string $resourceType,
        public readonly array $ruleNames,
        public readonly ?string $failureType = null,
    ) {
    }
}
