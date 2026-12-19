<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Tests\Support;

use GouveaTech\Authorization\Audit\AuthorizationAuditEvent;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\AuthorizationAuditHookInterface;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Role\RoleName;
use RuntimeException;

final class ArrayRoleAssignments implements RoleAssignmentProviderInterface
{
    /** @var array<string, list<RoleName>> */
    public array $rolesByIdentity = [];
    public bool $fail = false;
    /** @var list<string> */
    public array $lookups = [];

    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        $this->lookups[] = $principal->identifier;
        if ($this->fail) {
            throw new RuntimeException('role provider secret sentinel');
        }
        return $this->rolesByIdentity[self::identityKey($principal)] ?? [];
    }

    public static function identityKey(AuthorizationPrincipal $principal): string
    {
        return $principal->subject . ':' . $principal->identifier . ':' . $principal->context;
    }
}

final class ArrayPermissionAssignments implements PermissionAssignmentProviderInterface
{
    /** @var array<string, list<AuthorizationVote>> */
    public array $directVotes = [];
    /** @var array<string, list<AuthorizationVote>> */
    public array $roleVotes = [];
    public bool $fail = false;

    public function directVotesFor(
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        if ($this->fail) {
            throw new RuntimeException('permission provider secret sentinel');
        }
        return $this->directVotes[ArrayRoleAssignments::identityKey($principal) . ':' . $permission->value] ?? [];
    }

    public function roleVotesFor(
        RoleName $role,
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        if ($this->fail) {
            throw new RuntimeException('permission provider secret sentinel');
        }
        return $this->roleVotes[$role->value . ':' . $permission->value] ?? [];
    }
}

final class RecordingAuditHook implements AuthorizationAuditHookInterface
{
    /** @var list<AuthorizationAuditEvent> */
    public array $events = [];
    public bool $fail = false;

    public function record(AuthorizationAuditEvent $event): void
    {
        if ($this->fail) {
            throw new RuntimeException('audit secret sentinel');
        }
        $this->events[] = $event;
    }
}
