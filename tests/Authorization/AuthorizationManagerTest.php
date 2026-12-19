<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Tests\Authorization;

use Fiber;
use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Authorization\AuthorizationTenantMode;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Context\TenantReference;
use GouveaTech\Authorization\Contract\AuthorizationPolicyInterface;
use GouveaTech\Authorization\Contract\CrossTenantAuthorizationInterface;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationOutcome;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Exception\InvalidRoleHierarchyException;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Policy\AuthorizationGate;
use GouveaTech\Authorization\Policy\ResourceOwnershipPolicy;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Request\AuthorizationResource;
use GouveaTech\Authorization\Role\RoleHierarchy;
use GouveaTech\Authorization\Role\RoleName;
use GouveaTech\Authorization\Tests\Support\ArrayPermissionAssignments;
use GouveaTech\Authorization\Tests\Support\ArrayRoleAssignments;
use GouveaTech\Authorization\Tests\Support\ArrayTenantMembershipProvider;
use GouveaTech\Authorization\Tests\Support\RecordingAuditHook;
use PHPUnit\Framework\TestCase;

final class AuthorizationManagerTest extends TestCase
{
    public function testMissingAssignmentsAndPoliciesDenyByDefault(): void
    {
        $manager = $this->manager(new ArrayRoleAssignments(), new ArrayPermissionAssignments());
        $this->assertSame(AuthorizationOutcome::DENIED, $manager->decide($this->request())->outcome);
        $this->assertFalse($manager->allows($this->request()));
    }

    public function testIndividualPermissionCanGrant(): void
    {
        $principal = $this->principal();
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':reports.export'] = [AuthorizationVote::GRANT];
        $this->assertTrue($this->manager(new ArrayRoleAssignments(), $permissions)->allows($this->request($principal, 'reports.export')));
    }

    public function testMultipleRolesAndInheritedPermissionsCanGrant(): void
    {
        $principal = $this->principal();
        $roles = new ArrayRoleAssignments();
        $roles->rolesByIdentity[ArrayRoleAssignments::identityKey($principal)] = [new RoleName('editor'), new RoleName('reviewer')];
        $permissions = new ArrayPermissionAssignments();
        $permissions->roleVotes['staff:documents.read'] = [AuthorizationVote::GRANT];
        $permissions->roleVotes['reviewer:documents.read'] = [AuthorizationVote::GRANT];
        $manager = $this->manager($roles, $permissions, [], new RoleHierarchy(['editor' => ['staff']]));
        $this->assertTrue($manager->allows($this->request($principal, 'documents.read')));
    }

    public function testAnyExplicitDenialOverridesRolePermissionAndGateGrants(): void
    {
        $principal = $this->principal();
        $roles = new ArrayRoleAssignments();
        $roles->rolesByIdentity[ArrayRoleAssignments::identityKey($principal)] = [new RoleName('editor')];
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':documents.update'] = [AuthorizationVote::DENY];
        $permissions->roleVotes['editor:documents.update'] = [AuthorizationVote::GRANT];
        $gate = new AuthorizationGate(new PermissionName('documents.update'), static fn (): AuthorizationVote => AuthorizationVote::GRANT);
        $decision = $this->manager($roles, $permissions, [$gate])->decide($this->request($principal, 'documents.update'));
        $this->assertSame(AuthorizationOutcome::DENIED, $decision->outcome);
        $this->assertSame('explicit_denial', $decision->reasonCode);
    }

    public function testPolicyDenialOverridesOwnershipGrant(): void
    {
        $principal = $this->principal();
        $resource = new AuthorizationResource('document', 'doc-1', $principal->reference());
        $owner = new ResourceOwnershipPolicy([new PermissionName('documents.delete')]);
        $deny = new AuthorizationGate(
            new PermissionName('documents.delete'),
            static fn (): AuthorizationVote => AuthorizationVote::DENY,
            'legal_hold',
        );
        $decision = $this->manager(new ArrayRoleAssignments(), new ArrayPermissionAssignments(), [$owner, $deny])
            ->decide($this->request($principal, 'documents.delete', null, $resource));
        $this->assertSame(AuthorizationOutcome::DENIED, $decision->outcome);
    }

    public function testInvalidGateResultFailsClosed(): void
    {
        $gate = new AuthorizationGate(
            new PermissionName('documents.read'),
            static fn (): string => 'grant',
        );
        $decision = $this->manager(new ArrayRoleAssignments(), new ArrayPermissionAssignments(), [$gate])
            ->decide($this->request());

        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $decision->outcome);
        $this->assertSame('authorization_provider_failure', $decision->reasonCode);
    }

    public function testResourceOwnershipAllowsOnlyExactOwner(): void
    {
        $owner = $this->principal();
        $other = $this->principal('bob');
        $resource = new AuthorizationResource('document', 'doc-1', $owner->reference());
        $policy = new ResourceOwnershipPolicy([new PermissionName('documents.edit')]);
        $manager = $this->manager(new ArrayRoleAssignments(), new ArrayPermissionAssignments(), [$policy]);
        $this->assertTrue($manager->allows($this->request($owner, 'documents.edit', null, $resource)));
        $this->assertSame(AuthorizationOutcome::DENIED, $manager->decide($this->request($other, 'documents.edit', null, $resource))->outcome);
    }

    public function testOwnershipPermissionDeniesWhenResourceWasNotResolved(): void
    {
        $principal = $this->principal();
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':documents.edit'] = [AuthorizationVote::GRANT];
        $policy = new ResourceOwnershipPolicy([new PermissionName('documents.edit')]);
        $decision = $this->manager(new ArrayRoleAssignments(), $permissions, [$policy])
            ->decide($this->request($principal, 'documents.edit'));

        $this->assertSame(AuthorizationOutcome::DENIED, $decision->outcome);
    }

    public function testTenantBoundaryDeniesCrossTenantAndMissingContext(): void
    {
        $principal = $this->principal();
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':documents.read'] = [AuthorizationVote::GRANT];
        $resource = new AuthorizationResource('document', 'doc-1', null, new TenantReference('text', 'tenant-b'));
        $manager = $this->manager(new ArrayRoleAssignments(), $permissions);
        $crossTenant = $manager->decide($this->request($principal, 'documents.read', new AuthorizationContext(new TenantReference('text', 'tenant-a')), $resource));
        $missingTenant = $manager->decide($this->request($principal, 'documents.read', new AuthorizationContext(), $resource));
        $this->assertSame('tenant_boundary_denied', $crossTenant->reasonCode);
        $this->assertSame('tenant_boundary_denied', $missingTenant->reasonCode);
    }

    public function testTenantContextDeniesResourceMissingAuthoritativeTenant(): void
    {
        $principal = $this->principal();
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':documents.read'] = [AuthorizationVote::GRANT];
        $resource = new AuthorizationResource('document', 'doc-1');
        $context = new AuthorizationContext(new TenantReference('text', 'tenant-a'));
        $decision = $this->manager(new ArrayRoleAssignments(), $permissions)
            ->decide($this->request($principal, 'documents.read', $context, $resource));

        $this->assertSame('tenant_boundary_denied', $decision->reasonCode);
    }

    public function testCrossTenantGrantRequiresExplicitApplicationPolicyAndPermission(): void
    {
        $principal = $this->principal();
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':documents.read'] = [AuthorizationVote::GRANT];
        $resource = new AuthorizationResource('document', 'doc-1', null, new TenantReference('text', 'tenant-b'));
        $context = new AuthorizationContext(new TenantReference('text', 'tenant-a'));
        $crossTenant = new class implements CrossTenantAuthorizationInterface {
            public function allows(AuthorizationRequest $request): bool
            {
                return $request->principal->identifier === 'alice';
            }
        };
        $manager = $this->manager(new ArrayRoleAssignments(), $permissions, [], null, $crossTenant);
        $this->assertTrue($manager->allows($this->request($principal, 'documents.read', $context, $resource)));
    }

    public function testProviderFailureReturnsUnavailableWithoutLeakingExceptionText(): void
    {
        $roles = new ArrayRoleAssignments();
        $roles->fail = true;
        $decision = $this->manager($roles, new ArrayPermissionAssignments())->decide($this->request());
        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $decision->outcome);
        $this->assertStringNotContainsString('secret sentinel', $decision->reasonCode);
    }

    public function testPermissionRevocationIsObservedWithoutDecisionCache(): void
    {
        $principal = $this->principal();
        $permissions = new ArrayPermissionAssignments();
        $key = ArrayRoleAssignments::identityKey($principal) . ':documents.read';
        $permissions->directVotes[$key] = [AuthorizationVote::GRANT];
        $manager = $this->manager(new ArrayRoleAssignments(), $permissions);
        $request = $this->request($principal, 'documents.read');
        $this->assertTrue($manager->allows($request));
        $permissions->directVotes[$key] = [AuthorizationVote::DENY];
        $this->assertFalse($manager->allows($request));
    }

    public function testAuditReceivesOnlyRedactedDecisionFields(): void
    {
        $principal = $this->principal();
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':documents.read'] = [AuthorizationVote::GRANT];
        $audit = new RecordingAuditHook();
        $manager = $this->manager(new ArrayRoleAssignments(), $permissions, [], null, null, $audit);
        $request = $this->request($principal, 'documents.read', null, new AuthorizationResource('document', 'sensitive-resource-id'));
        $this->assertTrue($manager->allows($request));
        $event = $audit->events[0];
        $this->assertSame(AuthorizationOutcome::GRANTED, $event->outcome);
        $this->assertSame('document', $event->resourceType);
        $this->assertObjectNotHasProperty('principal', $event);
        $this->assertObjectNotHasProperty('resourceIdentifier', $event);
    }

    public function testAuditFailureTurnsGrantIntoUnavailable(): void
    {
        $principal = $this->principal();
        $permissions = new ArrayPermissionAssignments();
        $permissions->directVotes[ArrayRoleAssignments::identityKey($principal) . ':documents.read'] = [AuthorizationVote::GRANT];
        $audit = new RecordingAuditHook();
        $audit->fail = true;
        $decision = $this->manager(new ArrayRoleAssignments(), $permissions, [], null, null, $audit)
            ->decide($this->request($principal, 'documents.read'));
        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $decision->outcome);
        $this->assertSame('authorization_audit_failure', $decision->reasonCode);
    }

    public function testFiberInterleavingDoesNotMixPrincipalState(): void
    {
        $roles = new class implements RoleAssignmentProviderInterface {
            public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
            {
                if ($principal->identifier === 'alice') {
                    Fiber::suspend();
                }
                return [];
            }
        };
        $permissions = new ArrayPermissionAssignments();
        $alice = $this->principal('alice');
        $bob = $this->principal('bob');
        $permissions->directVotes[ArrayRoleAssignments::identityKey($alice) . ':documents.read'] = [AuthorizationVote::GRANT];
        $permissions->directVotes[ArrayRoleAssignments::identityKey($bob) . ':documents.read'] = [AuthorizationVote::DENY];
        $manager = $this->manager($roles, $permissions);
        $aliceFiber = new Fiber(fn (): bool => $manager->allows($this->request($alice, 'documents.read')));
        $bobFiber = new Fiber(fn (): bool => $manager->allows($this->request($bob, 'documents.read')));
        $aliceFiber->start();
        $bobFiber->start();
        $aliceFiber->resume();
        $this->assertTrue($aliceFiber->getReturn());
        $this->assertFalse($bobFiber->getReturn());
    }

    public function testInvalidRoleHierarchyIsRejectedAtConstruction(): void
    {
        $this->expectException(InvalidRoleHierarchyException::class);
        new RoleHierarchy(['admin' => ['editor'], 'editor' => ['admin']]);
    }

    /** @param list<AuthorizationPolicyInterface> $policies */
    private function manager(
        RoleAssignmentProviderInterface $roles,
        ArrayPermissionAssignments $permissions,
        array $policies = [],
        ?RoleHierarchy $hierarchy = null,
        ?CrossTenantAuthorizationInterface $crossTenant = null,
        ?RecordingAuditHook $audit = null,
        AuthorizationTenantMode $tenantMode = AuthorizationTenantMode::SINGLE_TENANT,
        ?ArrayTenantMembershipProvider $tenantMembership = null,
    ): AuthorizationManager {
        return new AuthorizationManager(
            $roles,
            $permissions,
            $tenantMode,
            $tenantMembership,
            $policies,
            $hierarchy,
            $crossTenant,
            $audit,
        );
    }

    private function principal(string $identifier = 'alice', string $context = 'tenant:one'): AuthorizationPrincipal
    {
        return new AuthorizationPrincipal('user', $identifier, $context, 'version-1');
    }

    private function request(
        ?AuthorizationPrincipal $principal = null,
        string $permission = 'documents.read',
        ?AuthorizationContext $context = null,
        ?AuthorizationResource $resource = null,
    ): AuthorizationRequest {
        return new AuthorizationRequest(
            $principal ?? $this->principal(),
            new PermissionName($permission),
            $context ?? new AuthorizationContext(),
            $resource,
        );
    }
}
