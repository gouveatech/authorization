<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Identity;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authorization\Context\TenantReference;
use InvalidArgumentException;

/** Immutable authorization view of an authenticated identity; roles and permissions are never trusted from it. */
final class AuthorizationPrincipal
{
    public function __construct(
        #[\SensitiveParameter] public readonly string $subject,
        #[\SensitiveParameter] public readonly string $identifier,
        #[\SensitiveParameter] public readonly string $context,
        #[\SensitiveParameter] public readonly string $version,
    ) {
        if (preg_match('/\A[a-z][a-z0-9._-]{0,63}\z/D', $subject) !== 1) {
            throw new InvalidArgumentException('The principal subject is invalid.');
        }
        self::validateValue($identifier, 'identifier', 255);
        self::validateValue($context, 'context', 255);
        self::validateValue($version, 'version', 128);
    }

    public static function fromAuthenticatedIdentity(#[\SensitiveParameter] AuthenticatedIdentity $identity): self
    {
        return new self($identity->subject, $identity->identifier, $identity->context, $identity->version);
    }

    public function reference(?TenantReference $tenant = null): PrincipalReference
    {
        return new PrincipalReference($this->subject, $this->identifier, $this->context, $tenant);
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
        throw new \LogicException('An authorization principal cannot be serialized.');
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('An authorization principal cannot be unserialized.');
    }
}
