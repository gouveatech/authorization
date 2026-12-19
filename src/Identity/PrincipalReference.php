<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Identity;

use GouveaTech\Authorization\Context\TenantReference;
use InvalidArgumentException;

/** Stable owner identity, optionally tenant-bound when owner identifiers are tenant-local. */
final class PrincipalReference
{
    public function __construct(
        #[\SensitiveParameter] public readonly string $subject,
        #[\SensitiveParameter] public readonly string $identifier,
        #[\SensitiveParameter] public readonly string $context,
        #[\SensitiveParameter] public readonly ?TenantReference $tenant = null,
    ) {
        if (preg_match('/\A[a-z][a-z0-9._-]{0,63}\z/D', $subject) !== 1) {
            throw new InvalidArgumentException('The principal subject is invalid.');
        }
        self::validateValue($identifier, 'identifier', 255);
        self::validateValue($context, 'context', 255);
    }

    public function equals(self $other): bool
    {
        return hash_equals($this->subject, $other->subject)
            && hash_equals($this->identifier, $other->identifier)
            && hash_equals($this->context, $other->context)
            && (($this->tenant === null && $other->tenant === null)
                || ($this->tenant !== null && $other->tenant !== null && $this->tenant->equals($other->tenant)));
    }

    private static function validateValue(#[\SensitiveParameter] string $value, string $name, int $maxLength): void
    {
        if ($value === ''
            || strlen($value) > $maxLength
            || preg_match('//u', $value) !== 1
            || preg_match('/[\x00-\x1f\x7f]/', $value) === 1
        ) {
            throw new InvalidArgumentException(sprintf('The principal %s is invalid.', $name));
        }
    }

    /** @return array<never, never> */
    public function __serialize(): array
    {
        throw new \LogicException('A principal reference cannot be serialized.');
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('A principal reference cannot be unserialized.');
    }
}
