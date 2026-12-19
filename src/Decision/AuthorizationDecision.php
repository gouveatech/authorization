<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Decision;

use InvalidArgumentException;

/** Immutable result with a safe reason code; never contains provider exceptions or sensitive input. */
final class AuthorizationDecision
{
    private function __construct(
        public readonly AuthorizationOutcome $outcome,
        public readonly string $reasonCode,
    ) {
        if (preg_match('/\A[a-z][a-z0-9_]{0,63}\z/D', $reasonCode) !== 1) {
            throw new InvalidArgumentException('The authorization reason code is invalid.');
        }
    }

    public static function granted(): self
    {
        return new self(AuthorizationOutcome::GRANTED, 'explicit_grant');
    }

    public static function denied(string $reasonCode = 'default_deny'): self
    {
        return new self(AuthorizationOutcome::DENIED, $reasonCode);
    }

    public static function unavailable(string $reasonCode = 'authorization_unavailable'): self
    {
        return new self(AuthorizationOutcome::UNAVAILABLE, $reasonCode);
    }

    public function isGranted(): bool
    {
        return $this->outcome === AuthorizationOutcome::GRANTED;
    }

    public function isDenied(): bool
    {
        return $this->outcome === AuthorizationOutcome::DENIED;
    }

    public function isUnavailable(): bool
    {
        return $this->outcome === AuthorizationOutcome::UNAVAILABLE;
    }

    /** @return array<never, never> */
    public function __serialize(): array
    {
        throw new \LogicException('An authorization decision cannot be serialized.');
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('An authorization decision cannot be unserialized.');
    }
}
