<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Permission;

use InvalidArgumentException;

/** Application-defined ability such as "documents.update"; wildcard grants are deliberately unsupported. */
final class PermissionName
{
    public function __construct(#[\SensitiveParameter] public readonly string $value)
    {
        if (strlen($value) > 192 || preg_match('/\A[a-z][a-z0-9]*(?:[._:-][a-z0-9]+)*\z/D', $value) !== 1) {
            throw new InvalidArgumentException('The permission name is invalid.');
        }
    }

    public function equals(self $other): bool
    {
        return hash_equals($this->value, $other->value);
    }
}
