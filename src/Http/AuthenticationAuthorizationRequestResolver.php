<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Http;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authorization\Contract\AuthorizationContextResolverInterface;
use GouveaTech\Authorization\Contract\AuthorizationRequestResolverInterface;
use GouveaTech\Authorization\Contract\AuthorizationResourceResolverInterface;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use Psr\Http\Message\ServerRequestInterface;

/** Bridges the immutable identity attribute created by AuthenticationMiddleware into an authorization request. */
final class AuthenticationAuthorizationRequestResolver implements AuthorizationRequestResolverInterface
{
    private AuthorizationContextResolverInterface $contextResolver;

    private AuthorizationResourceResolverInterface $resourceResolver;

    public function __construct(
        ?AuthorizationContextResolverInterface $contextResolver = null,
        ?AuthorizationResourceResolverInterface $resourceResolver = null,
    ) {
        $this->contextResolver = $contextResolver ?? new EmptyAuthorizationContextResolver();
        $this->resourceResolver = $resourceResolver ?? new EmptyAuthorizationResourceResolver();
    }

    public function resolve(ServerRequestInterface $request, PermissionName $permission): ?AuthorizationRequest
    {
        $identity = $request->getAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE);
        if (!$identity instanceof AuthenticatedIdentity) {
            return null;
        }

        $principal = AuthorizationPrincipal::fromAuthenticatedIdentity($identity);
        $context = $this->contextResolver->resolve($request, $principal);
        $resource = $this->resourceResolver->resolve($request, $principal, $context);

        return new AuthorizationRequest($principal, $permission, $context, $resource);
    }
}
