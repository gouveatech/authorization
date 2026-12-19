<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Permission;

use InvalidArgumentException;

/** Application-defined ability such as "documents.update"; wildcard grants are deliberately unsupported. */
final class PermissionName
{
    public function __construct(#[\SensitiveParameter] public readonly string $value)
    {
        self::assertValid($value);
    }

    public function equals(self $other): bool
    {
        return hash_equals($this->value, $other->value);
    }

    /** @return array{value: string} */
    public function __serialize(): array
    {
        return ['value' => $this->value];
    }

    /** @param array<array-key, mixed> $data Restored values pass through the same validation as the constructor. */
    public function __unserialize(array $data): void
    {
        $value = $data['value'] ?? null;
        if (count($data) !== 1 || !is_string($value)) {
            throw new InvalidArgumentException('The permission name is invalid.');
        }
        self::assertValid($value);
        $this->value = $value;
    }

    private static function assertValid(#[\SensitiveParameter] string $value): void
    {
        if (strlen($value) > 192 || preg_match('/\A[a-z][a-z0-9]*(?:[._:-][a-z0-9]+)*\z/D', $value) !== 1) {
            throw new InvalidArgumentException('The permission name is invalid.');
        }
    }
}
