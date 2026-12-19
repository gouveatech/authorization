<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Request;

use GouveaTech\Authorization\Context\TenantReference;
use GouveaTech\Authorization\Identity\PrincipalReference;
use InvalidArgumentException;
use LogicException;

/** Metadata for a domain object already resolved by the application through a trusted, tenant-aware lookup. */
final class AuthorizationResource
{
    public function __construct(
        public readonly string $type,
        #[\SensitiveParameter] public readonly string $identifier,
        public readonly ?PrincipalReference $owner = null,
        public readonly ?TenantReference $tenant = null,
        #[\SensitiveParameter] public readonly ?object $subject = null,
    ) {
        if (preg_match('/\A[A-Za-z][A-Za-z0-9_.\\\\-]{0,127}\z/D', $type) !== 1) {
            throw new InvalidArgumentException('The authorization resource type is invalid.');
        }
        if ($identifier === '' || strlen($identifier) > 256 || preg_match('/[\x00-\x1f\x7f]/', $identifier) === 1) {
            throw new InvalidArgumentException('The authorization resource identifier is invalid.');
        }
    }

    /** @return array<never, never> */
    public function __serialize(): array
    {
        throw new \LogicException('An authorization resource cannot be serialized.');
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('An authorization resource cannot be unserialized.');
    }
}
