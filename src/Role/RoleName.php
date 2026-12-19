<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Role;

use InvalidArgumentException;

/** Opaque role key owned by the consuming application; the package defines no universal roles. */
final class RoleName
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
            throw new InvalidArgumentException('The role name is invalid.');
        }
        self::assertValid($value);
        $this->value = $value;
    }

    private static function assertValid(#[\SensitiveParameter] string $value): void
    {
        if (strlen($value) > 128 || preg_match('/\A[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\z/D', $value) !== 1) {
            throw new InvalidArgumentException('The role name is invalid.');
        }
    }
}
