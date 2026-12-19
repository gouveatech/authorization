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
        if (!in_array($type, ['integer', 'text'], true)) {
            throw new InvalidArgumentException('The tenant ID type is invalid.');
        }
        if ($type === 'integer' && preg_match('/\A(?:0|[1-9][0-9]*)\z/D', $value) !== 1) {
            throw new InvalidArgumentException('The integer tenant ID is invalid.');
        }
        if ($type === 'text' && preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/D', $value) !== 1) {
            throw new InvalidArgumentException('The text tenant ID is invalid.');
        }
    }

    public static function fromMultitenantId(TenantId $tenantId): self
    {
        return new self($tenantId->type()->value, $tenantId->value());
    }

    public function equals(self $other): bool
    {
        return $this->type === $other->type && hash_equals($this->value, $other->value);
    }
}
