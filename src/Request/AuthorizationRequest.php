<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Request;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use LogicException;

/** Complete, immutable input to one decision. No field is stored on the manager between calls. */
final class AuthorizationRequest
{
    public function __construct(
        #[\SensitiveParameter] public readonly AuthorizationPrincipal $principal,
        public readonly PermissionName $permission,
        #[\SensitiveParameter] public readonly AuthorizationContext $context,
        #[\SensitiveParameter] public readonly ?AuthorizationResource $resource = null,
    ) {
    }

    /** @return array<never, never> */
    public function __serialize(): array
    {
        throw new \LogicException('An authorization request cannot be serialized.');
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('An authorization request cannot be unserialized.');
    }
}
