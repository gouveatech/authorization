<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Policy;

use GouveaTech\Authorization\Contract\AuthorizationPolicyInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use InvalidArgumentException;

/** Owner-only rule for explicitly selected actions; resources must have been loaded by trusted application code. */
final class ResourceOwnershipPolicy implements AuthorizationPolicyInterface
{
    /** @var list<PermissionName> */
    private array $permissions;

    /** @param array<array-key, mixed> $permissions */
    public function __construct(array $permissions, private readonly string $policyName = 'resource_owner')
    {
        if (preg_match('/\A[a-z][a-z0-9_.-]{0,63}\z/D', $policyName) !== 1) {
            throw new InvalidArgumentException('The authorization policy name is invalid.');
        }
        $validatedPermissions = [];
        foreach ($permissions as $permission) {
            if (!$permission instanceof PermissionName) {
                throw new InvalidArgumentException('Every ownership permission must be a PermissionName.');
            }
            $validatedPermissions[] = $permission;
        }
        $this->permissions = $validatedPermissions;
    }

    public function name(): string
    {
        return $this->policyName;
    }

    public function supports(AuthorizationRequest $request): bool
    {
        foreach ($this->permissions as $permission) {
            if ($permission->equals($request->permission)) {
                return true;
            }
        }

        return false;
    }

    public function vote(AuthorizationRequest $request): AuthorizationVote
    {
        $owner = $request->resource?->owner;
        return $owner !== null && $owner->equals($request->principal->reference($request->context->tenant))
            ? AuthorizationVote::GRANT
            : AuthorizationVote::DENY;
    }
}
