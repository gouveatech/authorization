<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Http;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\AuthorizationResourceResolverInterface;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Request\AuthorizationResource;
use Psr\Http\Message\ServerRequestInterface;

/** Empty resource resolver for gates that do not authorize a domain object. */
final class EmptyAuthorizationResourceResolver implements AuthorizationResourceResolverInterface
{
    public function resolve(
        ServerRequestInterface $request,
        AuthorizationPrincipal $principal,
        AuthorizationContext $context,
    ): ?AuthorizationResource {
        return null;
    }
}
