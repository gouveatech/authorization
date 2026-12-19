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

    public function __serialize(): array
    {
        throw new LogicException('Authorization requests cannot be serialized.');
    }
}
