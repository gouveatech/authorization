<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Tests\Http;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Authorization\AuthorizationTenantMode;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\AuthenticationFailureResponderInterface;
use GouveaTech\Authorization\Contract\AuthorizationManagerInterface;
use GouveaTech\Authorization\Contract\AuthorizationRequestResolverInterface;
use GouveaTech\Authorization\Decision\AuthorizationDecision;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Http\AuthenticationAuthorizationRequestResolver;
use GouveaTech\Authorization\Http\AuthorizationMiddleware;
use GouveaTech\Authorization\Http\SessionLoginRedirectResponder;
use GouveaTech\Authorization\Http\WwwAuthenticateResponder;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Request\AuthorizationResource;
use GouveaTech\Authorization\Tests\Support\ArrayPermissionAssignments;
use GouveaTech\Authorization\Tests\Support\ArrayRoleAssignments;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class AuthorizationMiddlewareTest extends TestCase
{
    public function testExplicitGrantReachesProtectedHandler(): void
    {
        $manager = new AuthorizationManager(new ArrayRoleAssignments(), $this->allowedPermissions(), AuthorizationTenantMode::SINGLE_TENANT);
        $factory = new Psr17Factory();
        $middleware = new AuthorizationMiddleware(
            $manager,
            new AuthenticationAuthorizationRequestResolver(),
            new PermissionName('reports.view'),
            $factory,
            $factory,
            new SessionLoginRedirectResponder($factory, '/login'),
        );
        $request = (new ServerRequest('GET', '/reports'))
            ->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, new AuthenticatedIdentity('user', 'alice', 'app', 'v1'));
        $handler = new class($factory) implements RequestHandlerInterface {
            public bool $called = false;
            public function __construct(private Psr17Factory $factory)
            {
            }
            public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                $this->called = true;
                return $this->factory->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertTrue($handler->called);
    }

    public function testSessionAuthenticationFailureRedirectsWithoutFakeChallenge(): void
    {
        $factory = new Psr17Factory();
        $middleware = $this->middleware(new ArrayPermissionAssignments(), $factory);
        $handler = new class($factory) implements RequestHandlerInterface {
            public bool $called = false;
            public function __construct(private Psr17Factory $factory)
            {
            }
            public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                $this->called = true;
                return $this->factory->createResponse(200);
            }
        };

        $response = $middleware->process(new ServerRequest('GET', '/reports'), $handler);
        $this->assertSame(302, $response->getStatusCode());
        $this->assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        $this->assertSame('/login', $response->getHeaderLine('Location'));
        $this->assertSame('', $response->getHeaderLine('WWW-Authenticate'));
        $this->assertFalse($handler->called);
    }

    public function testHttpAuthenticationChallengeProducesStandardsShaped401(): void
    {
        $factory = new Psr17Factory();
        $manager = new AuthorizationManager(new ArrayRoleAssignments(), new ArrayPermissionAssignments(), AuthorizationTenantMode::SINGLE_TENANT);
        $middleware = new AuthorizationMiddleware(
            $manager,
            new AuthenticationAuthorizationRequestResolver(),
            new PermissionName('reports.view'),
            $factory,
            $factory,
            new WwwAuthenticateResponder($factory, $factory, 'Basic realm="reports"'),
        );
        $response = $middleware->process(
            new ServerRequest('GET', '/reports'),
            new class($factory) implements RequestHandlerInterface {
                public function __construct(private Psr17Factory $factory)
                {
                }
                public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
                {
                    return $this->factory->createResponse(200);
                }
            },
        );

        $this->assertSame(401, $response->getStatusCode());
        $this->assertSame('Basic realm="reports"', $response->getHeaderLine('WWW-Authenticate'));
        $this->assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testInvalidAuthenticationChallengeIsRejected(): void
    {
        $factory = new Psr17Factory();
        $this->expectException(\InvalidArgumentException::class);
        new WwwAuthenticateResponder($factory, $factory, "Bearer\r\nX-Forged: yes");
    }

    public function testSessionLoginRedirectRejectsNetworkPath(): void
    {
        $factory = new Psr17Factory();
        $this->expectException(\InvalidArgumentException::class);
        new SessionLoginRedirectResponder($factory, '//attacker.example/login');
    }

    public function testSessionLoginRedirectRejectsBackslashPath(): void
    {
        $factory = new Psr17Factory();
        $this->expectException(\InvalidArgumentException::class);
        new SessionLoginRedirectResponder($factory, '/\\attacker.example/login');
    }

    public function testResponderCannotEmit401WithoutChallenge(): void
    {
        $factory = new Psr17Factory();
        $responder = new class($factory) implements AuthenticationFailureResponderInterface {
            public function __construct(private Psr17Factory $factory)
            {
            }
            public function respond(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                return $this->factory->createResponse(401);
            }
        };
        $response = $this->middleware(new ArrayPermissionAssignments(), $factory, $responder)->process(
            new ServerRequest('GET', '/reports'),
            new class($factory) implements RequestHandlerInterface {
                public function __construct(private Psr17Factory $factory)
                {
                }
                public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
                {
                    return $this->factory->createResponse(200);
                }
            },
        );

        $this->assertSame(503, $response->getStatusCode());
        $this->assertSame('', $response->getHeaderLine('WWW-Authenticate'));
    }

    public function testDeniedAndUnavailableDecisionsNeverReachHandler(): void
    {
        $factory = new Psr17Factory();
        $request = (new ServerRequest('GET', '/reports'))
            ->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, new AuthenticatedIdentity('user', 'alice', 'app', 'v1'));
        $handler = new class($factory) implements RequestHandlerInterface {
            public bool $called = false;
            public function __construct(private Psr17Factory $factory)
            {
            }
            public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                $this->called = true;
                return $this->factory->createResponse(200);
            }
        };

        $denied = $this->middleware(new ArrayPermissionAssignments(), $factory)->process($request, $handler);
        $this->assertSame(403, $denied->getStatusCode());
        $this->assertSame('', $denied->getHeaderLine('WWW-Authenticate'));
        $this->assertSame('Access denied.', (string) $denied->getBody());

        $unavailableManager = new class implements AuthorizationManagerInterface {
            public function decide(AuthorizationRequest $request): AuthorizationDecision
            {
                return AuthorizationDecision::unavailable('authorization_provider_failure');
            }
            public function allows(AuthorizationRequest $request): bool
            {
                return false;
            }
        };
        $unavailable = (new AuthorizationMiddleware(
            $unavailableManager,
            new AuthenticationAuthorizationRequestResolver(),
            new PermissionName('reports.view'),
            $factory,
            $factory,
            new SessionLoginRedirectResponder($factory, '/login'),
        ))->process($request, $handler);
        $this->assertSame(503, $unavailable->getStatusCode());
        $this->assertSame('Authorization is temporarily unavailable.', (string) $unavailable->getBody());
        $this->assertSame('', $unavailable->getHeaderLine('WWW-Authenticate'));
        $this->assertFalse($handler->called);
    }

    public function testHandlerReceivesExactAuthorizedResourceAndClientAttributeIsReplaced(): void
    {
        $factory = new Psr17Factory();
        $principal = new AuthorizationPrincipal('user', 'alice', 'app', 'v1');
        $resource = new AuthorizationResource('document', 'server-resolved');
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':reports.view'] = [AuthorizationVote::GRANT];
        $resolver = new class($principal, $resource) implements AuthorizationRequestResolverInterface {
            public function __construct(private AuthorizationPrincipal $principal, private AuthorizationResource $resource)
            {
            }
            public function resolve(ServerRequestInterface $request, PermissionName $permission): AuthorizationRequest
            {
                return new AuthorizationRequest($this->principal, $permission, new AuthorizationContext(), $this->resource);
            }
        };
        $middleware = new AuthorizationMiddleware(
            new AuthorizationManager(new ArrayRoleAssignments(), $permissions, AuthorizationTenantMode::SINGLE_TENANT),
            $resolver,
            new PermissionName('reports.view'),
            $factory,
            $factory,
            new SessionLoginRedirectResponder($factory, '/login'),
        );
        $clientValue = new AuthorizationResource('document', 'client-controlled');
        $request = (new ServerRequest('GET', '/reports'))
            ->withAttribute(AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE, $clientValue);
        $handler = new class($factory) implements RequestHandlerInterface {
            public ?AuthorizationResource $receivedResource = null;
            public function __construct(private Psr17Factory $factory)
            {
            }
            public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                $resource = $request->getAttribute(AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE);
                $this->receivedResource = $resource instanceof AuthorizationResource ? $resource : null;
                return $this->factory->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame($resource, $handler->receivedResource);
        $this->assertNotSame($clientValue, $handler->receivedResource);
    }

    public function testMiddlewareRemovesPreexistingAuthorizedResourceWhenResolverHasNone(): void
    {
        $factory = new Psr17Factory();
        $principal = new AuthorizationPrincipal('user', 'alice', 'app', 'v1');
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':reports.view'] = [AuthorizationVote::GRANT];
        $resolver = new class($principal) implements AuthorizationRequestResolverInterface {
            public function __construct(private AuthorizationPrincipal $principal)
            {
            }
            public function resolve(ServerRequestInterface $request, PermissionName $permission): AuthorizationRequest
            {
                return new AuthorizationRequest($this->principal, $permission, new AuthorizationContext());
            }
        };
        $middleware = new AuthorizationMiddleware(
            new AuthorizationManager(new ArrayRoleAssignments(), $permissions, AuthorizationTenantMode::SINGLE_TENANT),
            $resolver,
            new PermissionName('reports.view'),
            $factory,
            $factory,
            new SessionLoginRedirectResponder($factory, '/login'),
        );
        $request = (new ServerRequest('GET', '/reports'))
            ->withAttribute(AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE, 'stale-untrusted-value');
        $handler = new class($factory) implements RequestHandlerInterface {
            public bool $attributePresent = true;
            public function __construct(private Psr17Factory $factory)
            {
            }
            public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                $this->attributePresent = $request->getAttribute(AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE, null) !== null;
                return $this->factory->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertFalse($handler->attributePresent);
    }

    public function testResolverFailureIsSanitizedAndFailsClosed(): void
    {
        $resolver = new class implements AuthorizationRequestResolverInterface {
            public function resolve(ServerRequestInterface $request, PermissionName $permission): ?AuthorizationRequest
            {
                throw new \RuntimeException('tenant secret sentinel');
            }
        };
        $factory = new Psr17Factory();
        $middleware = new AuthorizationMiddleware(
            new AuthorizationManager(new ArrayRoleAssignments(), new ArrayPermissionAssignments(), AuthorizationTenantMode::SINGLE_TENANT),
            $resolver,
            new PermissionName('reports.view'),
            $factory,
            $factory,
            new SessionLoginRedirectResponder($factory, '/login'),
        );
        $request = (new ServerRequest('GET', '/reports'))
            ->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, new AuthenticatedIdentity('user', 'alice', 'app', 'v1'));
        $response = $middleware->process($request, new class($factory) implements RequestHandlerInterface {
            public function __construct(private Psr17Factory $factory)
            {
            }
            public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                return $this->factory->createResponse(200);
            }
        });

        $this->assertSame(503, $response->getStatusCode());
        $this->assertStringNotContainsString('tenant secret', (string) $response->getBody());
    }

    private function middleware(
        ArrayPermissionAssignments $permissions,
        Psr17Factory $factory,
        ?AuthenticationFailureResponderInterface $failureResponder = null,
    ): AuthorizationMiddleware
    {
        $manager = new AuthorizationManager(new ArrayRoleAssignments(), $permissions, AuthorizationTenantMode::SINGLE_TENANT);
        return new AuthorizationMiddleware(
            $manager,
            new AuthenticationAuthorizationRequestResolver(),
            new PermissionName('reports.view'),
            $factory,
            $factory,
            $failureResponder ?? new SessionLoginRedirectResponder($factory, '/login'),
        );
    }

    private function allowedPermissions(): ArrayPermissionAssignments
    {
        $principal = new AuthorizationPrincipal('user', 'alice', 'app', 'v1');
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':reports.view'] = [AuthorizationVote::GRANT];
        return $permissions;
    }
}
