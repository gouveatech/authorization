<?php

declare(strict_types=1);

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Authorization\AuthorizationTenantMode;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Context\TenantReference;
use GouveaTech\Authorization\Contract\AuthorizationContextResolverInterface;
use GouveaTech\Authorization\Contract\AuthorizationResourceResolverInterface;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\TenantMembershipProviderInterface;
use GouveaTech\Authorization\Core\AuthorizationServiceProvider;
use GouveaTech\Authorization\Decision\AuthorizationOutcome;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Http\AuthenticationAuthorizationRequestResolver;
use GouveaTech\Authorization\Http\AuthorizationMiddleware;
use GouveaTech\Authorization\Http\SessionLoginRedirectResponder;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Policy\AuthorizationGate;
use GouveaTech\Authorization\Policy\ResourceOwnershipPolicy;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Request\AuthorizationResource;
use GouveaTech\Authorization\Request\AuthorizationResourceScope;
use GouveaTech\Authorization\Role\RoleHierarchy;
use GouveaTech\Authorization\Role\RoleName;
use GouveaTech\Core\Config\ConfigRepository;
use GouveaTech\Core\Container\Container;
use GouveaTech\Http\Middleware\MiddlewareQueue;
use GouveaTech\Multitenant\TenantId;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

$autoloadCandidates = [
    dirname(__DIR__, 3) . '/autoload.php',
    dirname(__DIR__) . '/vendor/autoload.php',
];

$autoloadPath = null;
foreach ($autoloadCandidates as $candidate) {
    if (is_file($candidate)) {
        $autoloadPath = $candidate;
        break;
    }
}

if ($autoloadPath === null) {
    throw new RuntimeException('Composer autoload.php was not found for the Authorization demo.');
}

require $autoloadPath;

function demoCheck(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

final class DemoRoleAssignments implements RoleAssignmentProviderInterface
{
    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        return $principal->identifier === 'alice' ? [new RoleName('editor')] : [];
    }
}

final class DemoPermissionAssignments implements PermissionAssignmentProviderInterface
{
    public function directVotesFor(
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        if ($principal->identifier === 'alice' && $permission->value === 'reports.export') {
            return [AuthorizationVote::GRANT];
        }
        return [];
    }

    public function roleVotesFor(
        RoleName $role,
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        if ($role->value === 'staff' && $permission->value === 'documents.read') {
            return [AuthorizationVote::GRANT];
        }
        if ($role->value === 'editor' && $permission->value === 'documents.update') {
            return [AuthorizationVote::GRANT];
        }
        return [];
    }
}

final class DemoTenantMembership implements TenantMembershipProviderInterface
{
    public function __construct(private TenantReference $tenant)
    {
    }

    public function belongsTo(AuthorizationPrincipal $principal, TenantReference $tenant): bool
    {
        return $principal->identifier === 'alice' && $this->tenant->equals($tenant);
    }
}

$tenantId = TenantId::fromText('acme');
$tenant = TenantReference::fromMultitenantId($tenantId);
$principal = AuthorizationPrincipal::fromAuthenticatedIdentity(
    new AuthenticatedIdentity('user', 'alice', 'tenant:acme', 'credential-v1'),
);
$document = new AuthorizationResource('document', 'doc-42', $principal->reference($tenant), $tenant, new stdClass());
$permissionAssignments = new DemoPermissionAssignments();
$ownership = new ResourceOwnershipPolicy([new PermissionName('documents.delete')]);
$exportGate = new AuthorizationGate(
    new PermissionName('reports.export'),
    static fn (AuthorizationRequest $request): AuthorizationVote => $request->context->attribute('export_enabled') === true
        ? AuthorizationVote::GRANT
        : AuthorizationVote::ABSTAIN,
    'report_export_gate',
);
$manager = new AuthorizationManager(
    new DemoRoleAssignments(),
    $permissionAssignments,
    AuthorizationTenantMode::STRICT_MULTITENANT,
    new DemoTenantMembership($tenant),
    [$ownership, $exportGate],
    new RoleHierarchy(['editor' => ['staff']]),
);
$context = new AuthorizationContext($tenant, attributes: ['export_enabled' => true]);

demoCheck($manager->allows(new AuthorizationRequest($principal, new PermissionName('documents.read'), $context)), 'Inherited role permission should grant read.');
demoCheck($manager->allows(new AuthorizationRequest($principal, new PermissionName('documents.update'), $context)), 'Editor permission should grant update.');
demoCheck($manager->allows(new AuthorizationRequest($principal, new PermissionName('documents.delete'), $context, $document)), 'Resource owner policy should grant delete.');
demoCheck($manager->allows(new AuthorizationRequest($principal, new PermissionName('reports.export'), $context)), 'Gate should grant export in trusted context.');
demoCheck($manager->allows(new AuthorizationRequest($principal, new PermissionName('documents.read'), $context, new AuthorizationResource('catalog', 'countries', scope: AuthorizationResourceScope::GLOBAL))), 'An explicit global resource still requires tenant membership and permission.');
demoCheck($manager->decide(new AuthorizationRequest($principal, new PermissionName('documents.update'), $context, new AuthorizationResource('document', 'doc-42', null, new TenantReference('text', 'other'))))->outcome === AuthorizationOutcome::DENIED, 'Cross-tenant access must be denied by default.');

$coreContainer = new Container();
(new AuthorizationServiceProvider($manager))->register($coreContainer, new ConfigRepository([]));
demoCheck($coreContainer->get(\GouveaTech\Authorization\Contract\AuthorizationManagerInterface::class) === $manager, 'Core provider should expose the manager.');

$requestResolver = new AuthenticationAuthorizationRequestResolver(
    new class($context) implements AuthorizationContextResolverInterface {
        public function __construct(private AuthorizationContext $context)
        {
        }
        public function resolve(ServerRequestInterface $request, AuthorizationPrincipal $principal): AuthorizationContext
        {
            return $this->context;
        }
    },
    new class($document) implements AuthorizationResourceResolverInterface {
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
    },
);
$factory = new Psr17Factory();
$routeMiddleware = new AuthorizationMiddleware(
    $manager,
    $requestResolver,
    new PermissionName('documents.update'),
    $factory,
    $factory,
    new SessionLoginRedirectResponder($factory, '/login'),
);
$route = new MiddlewareQueue([$routeMiddleware]);
$serverRequest = (new ServerRequest('PATCH', '/documents/42'))
    ->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, new AuthenticatedIdentity('user', 'alice', 'tenant:acme', 'credential-v1'));
$terminal = new class($factory) implements RequestHandlerInterface {
    public function __construct(private Psr17Factory $factory)
    {
    }
    public function handle(ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
    {
        return $this->factory->createResponse(204);
    }
};
$response = $route->handle($serverRequest, $terminal);
demoCheck($response->getStatusCode() === 204, 'PSR-15 protected route should reach its handler only after a grant.');

fwrite(STDOUT, "Authorization demo passed (strict tenant membership, global resource scope, RBAC, direct permission, gate, owner, tenant boundary, Core, PSR-15).\n");
