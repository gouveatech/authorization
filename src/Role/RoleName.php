<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Role;

use InvalidArgumentException;

/** Opaque role key owned by the consuming application; the package defines no universal roles. */
final class RoleName
{
    public function __construct(#[\SensitiveParameter] public readonly string $value)
    {
        if (strlen($value) > 128 || preg_match('/\A[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\z/D', $value) !== 1) {
            throw new InvalidArgumentException('The role name is invalid.');
        }
    }

    public function equals(self $other): bool
    {
        return hash_equals($this->value, $other->value);
    }
}
