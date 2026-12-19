<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Context;

use GouveaTech\Multitenant\TenantId;
use InvalidArgumentException;

/** Type-preserving tenant identity. Numeric text and integer tenant IDs remain distinct. */
final class TenantReference
{
    public function __construct(
        public readonly string $type,
        #[\SensitiveParameter] public readonly string $value,
    ) {
        self::assertValid($type, $value);
    }

    public static function fromMultitenantId(TenantId $tenantId): self
    {
        return new self($tenantId->type()->value, $tenantId->value());
    }

    /** @return array{type: string, value: string} */
    public function __serialize(): array
    {
        return ['type' => $this->type, 'value' => $this->value];
    }

    /** @param array<array-key, mixed> $data Restored values pass through the same validation as the constructor. */
    public function __unserialize(array $data): void
    {
        $type = $data['type'] ?? null;
        $value = $data['value'] ?? null;
        if (count($data) !== 2 || !is_string($type) || !is_string($value)) {
            throw new InvalidArgumentException('The tenant ID type is invalid.');
        }
        self::assertValid($type, $value);
        $this->type = $type;
        $this->value = $value;
    }

    public function equals(self $other): bool
    {
        return $this->type === $other->type && hash_equals($this->value, $other->value);
    }

    private static function assertValid(string $type, #[\SensitiveParameter] string $value): void
    {
        if (!in_array($type, ['integer', 'text'], true)) {
            throw new InvalidArgumentException('The tenant ID type is invalid.');
        }
        if ($type === 'integer' && (strlen($value) > 128 || preg_match('/\A(?:0|[1-9][0-9]*)\z/D', $value) !== 1)) {
            throw new InvalidArgumentException('The integer tenant ID is invalid.');
        }
        if ($type === 'text' && preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/D', $value) !== 1) {
            throw new InvalidArgumentException('The text tenant ID is invalid.');
        }
    }
}
