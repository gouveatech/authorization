<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Http;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\AuthorizationContextResolverInterface;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use Psr\Http\Message\ServerRequestInterface;

/** Empty context for applications without request-specific authorization context. */
final class EmptyAuthorizationContextResolver implements AuthorizationContextResolverInterface
{
    public function resolve(ServerRequestInterface $request, AuthorizationPrincipal $principal): AuthorizationContext
    {
        return new AuthorizationContext();
    }
}
