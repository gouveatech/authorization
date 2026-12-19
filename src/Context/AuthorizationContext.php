<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Context;

use InvalidArgumentException;

/** Immutable trusted context resolved by the application for one authorization check. */
final class AuthorizationContext
{
    /** @var array<string, bool|int|float|string|null> */
    public readonly array $attributes;

    /**
     * @param array<array-key, mixed> $attributes
     */
    public function __construct(
        public readonly ?TenantReference $tenant = null,
        #[\SensitiveParameter] public readonly ?string $correlationId = null,
        #[\SensitiveParameter] array $attributes = [],
    ) {
        if ($correlationId !== null && (strlen($correlationId) > 128 || preg_match('/[\x00-\x1f\x7f]/', $correlationId) === 1)) {
            throw new InvalidArgumentException('The authorization correlation ID is invalid.');
        }

        foreach ($attributes as $key => $value) {
            if (!is_string($key)
                || preg_match('/\A[a-z][a-z0-9_.-]{0,63}\z/D', $key) !== 1
                || (!is_scalar($value) && $value !== null)
                || (is_string($value) && (strlen($value) > 512 || preg_match('/[\x00-\x1f\x7f]/', $value) === 1))
            ) {
                throw new InvalidArgumentException('Authorization context attributes must be bounded scalar values.');
            }
        }

        $this->attributes = $attributes;
    }

    public function attribute(string $name): bool|int|float|string|null
    {
        return $this->attributes[$name] ?? null;
    }

    /** @return array<never, never> */
    public function __serialize(): array
    {
        throw new \LogicException('An authorization context cannot be serialized.');
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('An authorization context cannot be unserialized.');
    }
}
