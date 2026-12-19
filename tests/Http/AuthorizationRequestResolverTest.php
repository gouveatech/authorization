<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Tests\Http;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\AuthorizationContextResolverInterface;
use GouveaTech\Authorization\Contract\AuthorizationResourceResolverInterface;
use GouveaTech\Authorization\Http\AuthenticationAuthorizationRequestResolver;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationResource;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

final class AuthorizationRequestResolverTest extends TestCase
{
    public function testMissingAuthenticationIdentityReturnsNull(): void
    {
        $resolver = new AuthenticationAuthorizationRequestResolver();
        $this->assertNull($resolver->resolve(new ServerRequest('GET', '/private'), new PermissionName('reports.view')));
    }

    public function testAuthenticatedIdentityUsesTrustedContextAndResourceResolvers(): void
    {
        $context = new AuthorizationContext(null, 'request-42', ['source' => 'trusted-router']);
        $resource = new AuthorizationResource('report', 'report-1');
        $contextResolver = new class($context) implements AuthorizationContextResolverInterface {
            public function __construct(private AuthorizationContext $context)
            {
            }
            public function resolve(ServerRequestInterface $request, AuthorizationPrincipal $principal): AuthorizationContext
            {
                return $this->context;
            }
        };
        $resourceResolver = new class($resource) implements AuthorizationResourceResolverInterface {
            public function __construct(private AuthorizationResource $resource)
            {
            }
            public function resolve(
                ServerRequestInterface $request,
                AuthorizationPrincipal $principal,
                AuthorizationContext $context,
            ): AuthorizationResource {
                return $this->resource;
            }
        };
        $resolver = new AuthenticationAuthorizationRequestResolver($contextResolver, $resourceResolver);
        $identity = new AuthenticatedIdentity('user', 'alice', 'tenant:one', 'version-2');
        $request = (new ServerRequest('GET', '/reports/1'))
            ->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, $identity);

        $resolved = $resolver->resolve($request, new PermissionName('reports.view'));

        self::assertNotNull($resolved);
        $this->assertSame('alice', $resolved->principal->identifier);
        $this->assertSame('version-2', $resolved->principal->version);
        $this->assertSame('request-42', $resolved->context->correlationId);
        $this->assertSame('report-1', $resolved->resource?->identifier);
    }
}
