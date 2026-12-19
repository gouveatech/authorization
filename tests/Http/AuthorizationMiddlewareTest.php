<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Tests\Http;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\AuthorizationManagerInterface;
use GouveaTech\Authorization\Contract\AuthorizationRequestResolverInterface;
use GouveaTech\Authorization\Decision\AuthorizationDecision;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Http\AuthenticationAuthorizationRequestResolver;
use GouveaTech\Authorization\Http\AuthorizationMiddleware;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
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
        $manager = new AuthorizationManager(new ArrayRoleAssignments(), $this->allowedPermissions());
        $factory = new Psr17Factory();
        $middleware = new AuthorizationMiddleware(
            $manager,
            new AuthenticationAuthorizationRequestResolver(),
            new PermissionName('reports.view'),
            $factory,
            $factory,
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

    public function testMissingIdentityReturnsGenericNoStore401(): void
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
        $this->assertSame(401, $response->getStatusCode());
        $this->assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        $this->assertSame('Authentication is required.', (string) $response->getBody());
        $this->assertFalse($handler->called);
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
        ))->process($request, $handler);
        $this->assertSame(503, $unavailable->getStatusCode());
        $this->assertSame('Authorization is temporarily unavailable.', (string) $unavailable->getBody());
        $this->assertFalse($handler->called);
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
            new AuthorizationManager(new ArrayRoleAssignments(), new ArrayPermissionAssignments()),
            $resolver,
            new PermissionName('reports.view'),
            $factory,
            $factory,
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

    private function middleware(ArrayPermissionAssignments $permissions, Psr17Factory $factory): AuthorizationMiddleware
    {
        $manager = new AuthorizationManager(new ArrayRoleAssignments(), $permissions);
        return new AuthorizationMiddleware(
            $manager,
            new AuthenticationAuthorizationRequestResolver(),
            new PermissionName('reports.view'),
            $factory,
            $factory,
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
