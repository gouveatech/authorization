<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Request\AuthorizationResource;
use Psr\Http\Message\ServerRequestInterface;

/** Resolves domain resources from trusted storage and applies tenant predicates before returning them. */
interface AuthorizationResourceResolverInterface
{
    public function resolve(
        ServerRequestInterface $request,
        AuthorizationPrincipal $principal,
        AuthorizationContext $context,
    ): ?AuthorizationResource;
}
