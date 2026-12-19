<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use Psr\Http\Message\ServerRequestInterface;

/** Resolves context from trusted application state, never directly from untrusted tenant headers or form fields. */
interface AuthorizationContextResolverInterface
{
    public function resolve(ServerRequestInterface $request, AuthorizationPrincipal $principal): AuthorizationContext;
}
