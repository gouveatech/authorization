<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Tests\Adversarial;

use Fiber;
use GouveaTech\Authentication\Contract\AuthenticationContextResolverInterface;
use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Http\AuthenticationMiddleware;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authorization\Audit\AuthorizationAuditEvent;
use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Authorization\AuthorizationTenantMode;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Context\TenantReference;
use GouveaTech\Authorization\Contract\AuthorizationAuditHookInterface;
use GouveaTech\Authorization\Contract\AuthorizationManagerInterface;
use GouveaTech\Authorization\Contract\AuthorizationPolicyInterface;
use GouveaTech\Authorization\Contract\BatchPermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\CrossTenantAuthorizationInterface;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationDecision;
use GouveaTech\Authorization\Decision\AuthorizationOutcome;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Exception\InvalidRoleHierarchyException;
use GouveaTech\Authorization\Http\AuthenticationAuthorizationRequestResolver;
use GouveaTech\Authorization\Http\AuthorizationMiddleware;
use GouveaTech\Authorization\Http\SessionLoginRedirectResponder;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Identity\PrincipalReference;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Policy\AuthorizationGate;
use GouveaTech\Authorization\Policy\ResourceOwnershipPolicy;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Request\AuthorizationResource;
use GouveaTech\Authorization\Request\AuthorizationResourceScope;
use GouveaTech\Authorization\Role\RoleHierarchy;
use GouveaTech\Authorization\Role\RoleName;
use GouveaTech\Core\Container\Container;
use GouveaTech\Multitenant\TenantId;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\SessionManagerInterface;
use Generator;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use RuntimeException;
use Throwable;

/** Independent re-audit (GT-FRAMEWORK-007-REAUDIT-001): each test pins one identified risk. */
final class AdversarialAuthorizationTest extends TestCase
{
    // ---------------------------------------------------------------- integrity of values

    public function testForgedSerializedDecisionCannotBecomeAGrant(): void
    {
        $forged = sprintf(
            'O:%d:"%s":2:{s:7:"outcome";E:%d:"%s:GRANTED";s:10:"reasonCode";s:14:"forged_by_blob";}',
            strlen(AuthorizationDecision::class),
            AuthorizationDecision::class,
            strlen(AuthorizationOutcome::class) + 8,
            AuthorizationOutcome::class,
        );
        $restored = null;
        try {
            $restored = @unserialize($forged);
        } catch (Throwable) {
            // Rejecting the payload is the safe behaviour.
        }
        $this->assertFalse($restored instanceof AuthorizationDecision && $restored->isGranted());
    }

    /** @return iterable<string, array{class-string}> */
    public static function guardedValueClasses(): iterable
    {
        yield 'request' => [AuthorizationRequest::class];
        yield 'context' => [AuthorizationContext::class];
        yield 'resource' => [AuthorizationResource::class];
        yield 'principal' => [AuthorizationPrincipal::class];
        yield 'principal reference' => [PrincipalReference::class];
        yield 'tenant reference' => [TenantReference::class];
        yield 'decision' => [AuthorizationDecision::class];
    }

    /** @param class-string $class */
    #[DataProvider('guardedValueClasses')]
    public function testUnserializeCannotBypassConstructorValidation(string $class): void
    {
        $blob = sprintf('O:%d:"%s":0:{}', strlen($class), $class);
        $object = null;
        try {
            $object = @unserialize($blob);
        } catch (Throwable) {
            $object = null;
        }
        $this->assertNull($object instanceof $class ? $object : null, 'An unvalidated ' . $class . ' instance was created by unserialize().');
    }

    public function testContextConstructionFailureDoesNotExposeAttributesInStackTrace(): void
    {
        if (PHP_VERSION_ID < 80200) {
            $this->markTestSkipped('#[SensitiveParameter] exists from PHP 8.2.');
        }
        $previous = ini_set('zend.exception_ignore_args', '0');
        try {
            new AuthorizationContext(null, null, ['plan' => "line\nbreak-SECRET-VALUE"]);
            $this->fail('The invalid attribute must be rejected.');
        } catch (Throwable $exception) {
            $frame = $exception->getTrace()[0];
            $this->assertSame('__construct', $frame['function']);
            $this->assertStringNotContainsString('SECRET-VALUE', var_export($frame['args'] ?? [], true));
        } finally {
            ini_set('zend.exception_ignore_args', $previous === false ? '1' : $previous);
        }
    }

    public function testIntegerTenantReferenceIsBoundedLikeMultitenant(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new TenantReference('integer', str_repeat('9', 129));
    }

    public function testValidatedValueObjectsSurviveRoundTripButForgedPayloadsAreRejected(): void
    {
        foreach ([new RoleName('editor'), new PermissionName('documents.read'), new TenantReference('integer', '42')] as $value) {
            $this->assertEquals($value, unserialize(serialize($value)));
        }
        $forged = [
            'O:%d:"%s":1:{s:5:"value";s:12:"Admin Group!";}' => RoleName::class,
            'O:%d:"%s":1:{s:5:"value";s:7:"Docs..X";}' => PermissionName::class,
            'O:%d:"%s":2:{s:4:"type";s:7:"integer";s:5:"value";s:3:"x-1";}' => TenantReference::class,
        ];
        foreach ($forged as $template => $class) {
            try {
                $restored = unserialize(sprintf($template, strlen($class), $class));
            } catch (Throwable) {
                $restored = null;
            }
            $this->assertNull($restored instanceof $class ? $restored : null, $class);
        }
    }

    public function testAuditEventNamesTheFailureClassButNeverTheMessage(): void
    {
        $hook = new class implements AuthorizationAuditHookInterface {
            public ?AuthorizationAuditEvent $event = null;
            public function record(AuthorizationAuditEvent $event): void
            {
                $this->event = $event;
            }
        };
        $permissions = $this->permissions(direct: static function (): array {
            throw new \DomainException('token=abc123');
        });
        (new AuthorizationManager(
            new EmptyRoles(),
            $permissions,
            AuthorizationTenantMode::SINGLE_TENANT,
            auditHook: $hook,
        ))->decide($this->request());
        $this->assertNotNull($hook->event);
        $this->assertSame(\DomainException::class, $hook->event->failureType);
        $this->assertStringNotContainsString('abc123', var_export($hook->event, true));

        $denied = new AuthorizationManager(
            new EmptyRoles(),
            $this->permissions(),
            AuthorizationTenantMode::SINGLE_TENANT,
            auditHook: $hook,
        );
        $denied->decide($this->request());
        $this->assertNull($hook->event->failureType);
    }

    public function testNoTenantOnEitherSideIsNotATenantViolation(): void
    {
        // Documented behaviour for single-tenant applications; multi-tenant consumers must always resolve a tenant.
        $granting = $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]);
        $resource = new AuthorizationResource('document', 'd1');
        $this->assertTrue($this->manager(new EmptyRoles(), $granting)->allows($this->request(resource: $resource)));
    }

    public function testMultitenantAdapterKeepsIntegerAndTextDistinct(): void
    {
        $integer = TenantReference::fromMultitenantId(TenantId::fromInteger(5));
        $text = TenantReference::fromMultitenantId(TenantId::fromText('5'));
        $this->assertFalse($integer->equals($text));
        $this->assertTrue($integer->equals(TenantReference::fromMultitenantId(TenantId::fromNumericString('5'))));
        $this->assertTrue($text->equals(new TenantReference('text', '5')));
    }

    // ---------------------------------------------------------------- provider behaviour

    public function testGrantYieldedBeforeProviderExceptionNeverSurvives(): void
    {
        $permissions = $this->permissions(direct: static function (): Generator {
            yield AuthorizationVote::GRANT;
            throw new RuntimeException('lazy provider failed after granting');
        });
        $decision = $this->manager(new EmptyRoles(), $permissions)->decide($this->request());
        $this->assertTrue($decision->isUnavailable());
        $this->assertFalse($decision->isGranted());
    }

    public function testDenyAfterGrantAndGrantAfterDenyBothDeny(): void
    {
        foreach ([[AuthorizationVote::GRANT, AuthorizationVote::DENY], [AuthorizationVote::DENY, AuthorizationVote::GRANT]] as $votes) {
            $permissions = $this->permissions(direct: static fn (): array => $votes);
            $decision = $this->manager(new EmptyRoles(), $permissions)->decide($this->request());
            $this->assertSame('explicit_denial', $decision->reasonCode);
        }
    }

    public function testRoleDenialOverridesDirectGrantAndHierarchyParentDenialReachesChild(): void
    {
        $permissions = $this->permissions(
            direct: static fn (): array => [AuthorizationVote::GRANT],
            role: static fn (RoleName $role): array => $role->value === 'base' ? [AuthorizationVote::DENY] : [AuthorizationVote::GRANT],
        );
        $manager = $this->manager(new FixedRoles('editor'), $permissions, hierarchy: new RoleHierarchy(['editor' => ['base']]));
        $this->assertSame('explicit_denial', $manager->decide($this->request())->reasonCode);
    }

    public function testInheritanceFlowsFromChildToParentNeverFromParentToChild(): void
    {
        $permissions = $this->permissions(role: static fn (RoleName $role): array => $role->value === 'editor'
            ? [AuthorizationVote::GRANT]
            : []);
        $hierarchy = new RoleHierarchy(['editor' => ['viewer']]);
        $this->assertFalse($this->manager(new FixedRoles('viewer'), $permissions, hierarchy: $hierarchy)->allows($this->request()));
        $this->assertTrue($this->manager(new FixedRoles('editor'), $permissions, hierarchy: $hierarchy)->allows($this->request()));
    }

    /** @return iterable<string, array{mixed}> */
    public static function malformedVotes(): iterable
    {
        yield 'string grant' => ['grant'];
        yield 'true' => [true];
        yield 'integer one' => [1];
        yield 'null' => [null];
        yield 'foreign enum' => [AuthorizationOutcome::GRANTED];
    }

    #[DataProvider('malformedVotes')]
    public function testMalformedProviderVoteIsUnavailableNotGrant(mixed $malformed): void
    {
        foreach (['direct', 'role'] as $source) {
            $permissions = $source === 'direct'
                ? $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT, $malformed])
                : $this->permissions(role: static fn (): array => [AuthorizationVote::GRANT, $malformed]);
            $decision = $this->manager(new FixedRoles('editor'), $permissions)->decide($this->request());
            $this->assertTrue($decision->isUnavailable(), $source);
        }
    }

    public function testMalformedRoleValueIsUnavailable(): void
    {
        $roles = new class(['admin']) implements RoleAssignmentProviderInterface {
            /** @param iterable<mixed> $assigned A bare string, not a RoleName. */
            public function __construct(private readonly iterable $assigned)
            {
            }
            public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
            {
                /** @var iterable<RoleName> */
                return $this->assigned;
            }
        };
        $permissions = $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]);
        $this->assertTrue($this->manager($roles, $permissions)->decide($this->request())->isUnavailable());
    }

    public function testEndlessRoleAssignmentStreamIsBoundedAndUnavailable(): void
    {
        $counter = new Counter();
        $roles = new class($counter) implements RoleAssignmentProviderInterface {
            public function __construct(private Counter $counter)
            {
            }
            public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
            {
                $role = new RoleName('editor');
                while ($this->counter->count < 200000) {
                    $this->counter->count++;
                    yield $role;
                }
            }
        };
        $permissions = $this->permissions(role: static fn (): array => [AuthorizationVote::GRANT]);
        $decision = $this->manager($roles, $permissions)->decide($this->request());
        $this->assertTrue($decision->isUnavailable());
        $this->assertLessThan(5000, $counter->count, 'The provider stream must not be consumed without a bound.');
    }

    public function testEndlessVoteStreamIsBoundedAndUnavailable(): void
    {
        $counter = new Counter();
        $permissions = $this->permissions(direct: static function () use ($counter): Generator {
            while ($counter->count < 200000) {
                $counter->count++;
                yield AuthorizationVote::ABSTAIN;
            }
        });
        $decision = $this->manager(new EmptyRoles(), $permissions)->decide($this->request());
        $this->assertTrue($decision->isUnavailable());
        $this->assertLessThan(5000, $counter->count, 'The vote stream must not be consumed without a bound.');
    }

    public function testRoleHierarchyLimitsAndCycles(): void
    {
        $chain = [];
        for ($i = 0; $i < 100; $i++) {
            $chain['r' . $i] = ['r' . ($i + 1)];
        }
        $hierarchy = new RoleHierarchy($chain);
        $names = array_map(static fn (RoleName $role): string => $role->value, $hierarchy->effectiveRoles([new RoleName('r0')]));
        $this->assertCount(101, $names);
        $this->assertSame(array_values(array_unique($names)), $names);

        foreach ([['a' => ['a']], ['a' => ['b'], 'b' => ['c'], 'c' => ['a']]] as $cyclic) {
            try {
                new RoleHierarchy($cyclic);
                $this->fail('A cycle must be rejected.');
            } catch (InvalidRoleHierarchyException) {
                $this->addToAssertionCount(1);
            }
        }
        $diamond = new RoleHierarchy(['a' => ['b', 'c'], 'b' => ['d'], 'c' => ['d']]);
        $this->assertCount(4, $diamond->effectiveRoles([new RoleName('a')]));
    }

    public function testEffectiveRoleSetOverLimitIsUnavailableNotTruncated(): void
    {
        $roles = [];
        for ($i = 0; $i < 513; $i++) {
            $roles[] = new RoleName('role' . $i);
        }
        $permissions = $this->permissions(role: static fn (RoleName $role): array => $role->value === 'role0'
            ? [AuthorizationVote::GRANT]
            : []);
        $decision = $this->manager(new FixedRoles(...array_map(static fn (RoleName $role): string => $role->value, $roles)), $permissions)
            ->decide($this->request());
        $this->assertTrue($decision->isUnavailable());
    }

    // ---------------------------------------------------------------- gates and policies

    public function testGateReturningBooleanOrNullNeverGrants(): void
    {
        foreach ([true, 1, 'grant', null] as $returned) {
            $gate = new AuthorizationGate(new PermissionName('documents.read'), static fn () => $returned);
            $decision = $this->manager(new EmptyRoles(), $this->permissions(), [$gate])->decide($this->request());
            $this->assertTrue($decision->isUnavailable());
        }
    }

    public function testInvalidPolicyNameIsRejectedOnlyWhenPolicyApplies(): void
    {
        $policy = new class implements AuthorizationPolicyInterface {
            public bool $applies = false;
            public function name(): string
            {
                return 'Bad Name!';
            }
            public function supports(AuthorizationRequest $request): bool
            {
                return $this->applies;
            }
            public function vote(AuthorizationRequest $request): AuthorizationVote
            {
                return AuthorizationVote::GRANT;
            }
        };
        $manager = $this->manager(new EmptyRoles(), $this->permissions(), [$policy]);
        $this->assertSame(AuthorizationOutcome::DENIED, $manager->decide($this->request())->outcome);
        $policy->applies = true;
        $this->assertTrue($manager->decide($this->request())->isUnavailable());
    }

    public function testNonPolicyObjectsAreRejectedAtConstruction(): void
    {
        $this->expectException(\UnexpectedValueException::class);
        new AuthorizationManager(
            new EmptyRoles(),
            $this->permissions(),
            AuthorizationTenantMode::SINGLE_TENANT,
            policies: [new \stdClass()],
        );
    }

    public function testOwnershipRequiresTheCompletePrincipalReference(): void
    {
        $permission = new PermissionName('documents.update');
        $policy = new ResourceOwnershipPolicy([$permission]);
        $manager = $this->manager(new EmptyRoles(), $this->permissions(), [$policy]);
        $cases = [
            ['user', 'alice', 'app', true],
            ['user', 'alice', 'admin', false],
            ['service', 'alice', 'app', false],
            ['user', 'Alice', 'app', false],
            ['user', 'alice ', 'app', false],
        ];
        foreach ($cases as [$subject, $identifier, $context, $expected]) {
            $resource = new AuthorizationResource('document', 'd1', new PrincipalReference($subject, $identifier, $context));
            $this->assertSame($expected, $manager->allows($this->request(permission: 'documents.update', resource: $resource)), "$subject/$identifier/$context");
        }
    }

    public function testOwnershipReferenceIsBoundToTheRequestTenant(): void
    {
        $principal = new AuthorizationPrincipal('user', 'alice', 'app', 'v1');
        $tenantA = new TenantReference('text', 'tenant-a');
        $tenantB = new TenantReference('text', 'tenant-b');
        $policy = new ResourceOwnershipPolicy([new PermissionName('documents.update')]);
        $manager = $this->manager(new EmptyRoles(), $this->permissions(), [$policy]);

        $sameTenantOwner = new AuthorizationResource(
            'document',
            'd1',
            new PrincipalReference('user', 'alice', 'app', $tenantA),
            $tenantA,
        );
        $otherTenantOwner = new AuthorizationResource(
            'document',
            'd1',
            new PrincipalReference('user', 'alice', 'app', $tenantB),
            $tenantA,
        );
        $context = new AuthorizationContext($tenantA);

        $this->assertSame(AuthorizationOutcome::GRANTED, $manager->decide($this->request(
            principal: $principal,
            permission: 'documents.update',
            context: $context,
            resource: $sameTenantOwner,
        ))->outcome);
        $this->assertSame(AuthorizationOutcome::DENIED, $manager->decide($this->request(
            principal: $principal,
            permission: 'documents.update',
            context: $context,
            resource: $otherTenantOwner,
        ))->outcome);
    }

    public function testRevokedPermissionDeniesEvenForTheOwner(): void
    {
        $permission = new PermissionName('documents.update');
        $policy = new ResourceOwnershipPolicy([$permission]);
        $permissions = $this->permissions(direct: static fn (): array => [AuthorizationVote::DENY]);
        $resource = new AuthorizationResource('document', 'd1', new PrincipalReference('user', 'alice', 'app'));
        $decision = $this->manager(new EmptyRoles(), $permissions, [$policy])->decide($this->request(permission: 'documents.update', resource: $resource));
        $this->assertSame('explicit_denial', $decision->reasonCode);
    }

    // ---------------------------------------------------------------- tenant isolation

    /** @return iterable<string, array{?TenantReference, ?TenantReference, bool}> */
    public static function tenantPairs(): iterable
    {
        yield 'same text' => [new TenantReference('text', 'a'), new TenantReference('text', 'a'), true];
        yield 'different text' => [new TenantReference('text', 'a'), new TenantReference('text', 'b'), false];
        yield 'case differs' => [new TenantReference('text', 'Acme'), new TenantReference('text', 'acme'), false];
        yield 'integer vs text' => [new TenantReference('integer', '5'), new TenantReference('text', '5'), false];
        yield 'context only' => [new TenantReference('text', 'a'), null, false];
        yield 'resource only' => [null, new TenantReference('text', 'a'), false];
    }

    #[DataProvider('tenantPairs')]
    public function testTenantBoundaryMatrix(?TenantReference $contextTenant, ?TenantReference $resourceTenant, bool $allowed): void
    {
        $permissions = $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]);
        $resource = new AuthorizationResource('document', 'd1', null, $resourceTenant);
        $request = $this->request(context: new AuthorizationContext($contextTenant), resource: $resource);
        $this->assertSame($allowed, $this->manager(new EmptyRoles(), $permissions)->allows($request));
    }

    public function testStrictMultitenancyRequiresTenantContextBeforeAnyPermissionLookup(): void
    {
        $membership = new \GouveaTech\Authorization\Tests\Support\ArrayTenantMembershipProvider();
        $lookups = new Counter();
        $permissions = $this->permissions(direct: static function () use ($lookups): array {
            $lookups->count++;
            return [AuthorizationVote::GRANT];
        });
        $manager = new AuthorizationManager(
            new EmptyRoles(),
            $permissions,
            AuthorizationTenantMode::STRICT_MULTITENANT,
            $membership,
        );

        $resource = new AuthorizationResource('catalog', 'global', scope: AuthorizationResourceScope::GLOBAL);
        foreach ([null, $resource] as $optionalResource) {
            $decision = $manager->decide($this->request(resource: $optionalResource));
            $this->assertSame(AuthorizationOutcome::DENIED, $decision->outcome);
            $this->assertSame('tenant_context_required', $decision->reasonCode);
        }

        $this->assertSame(0, $membership->calls);
        $this->assertSame(0, $lookups->count);
    }

    public function testStrictMultitenancyRequiresMembershipProviderAtConstruction(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new AuthorizationManager(
            new EmptyRoles(),
            $this->permissions(),
            AuthorizationTenantMode::STRICT_MULTITENANT,
        );
    }

    public function testStrictMultitenancyDeniesPrincipalWithoutMembershipAndPrincipalInOtherTenant(): void
    {
        $principal = new AuthorizationPrincipal('user', 'alice', 'app', 'v1');
        $tenantA = new TenantReference('text', 'tenant-a');
        $tenantB = new TenantReference('text', 'tenant-b');
        $membership = new \GouveaTech\Authorization\Tests\Support\ArrayTenantMembershipProvider();
        $lookups = new Counter();
        $permissions = $this->permissions(direct: static function () use ($lookups): array {
            $lookups->count++;
            return [AuthorizationVote::GRANT];
        });
        $manager = new AuthorizationManager(
            new EmptyRoles(),
            $permissions,
            AuthorizationTenantMode::STRICT_MULTITENANT,
            $membership,
        );

        $request = $this->request(
            principal: $principal,
            context: new AuthorizationContext($tenantA),
        );

        $decision = $manager->decide($request);
        $this->assertSame(AuthorizationOutcome::DENIED, $decision->outcome);
        $this->assertSame('tenant_membership_denied', $decision->reasonCode);

        $membership->memberships[\GouveaTech\Authorization\Tests\Support\ArrayTenantMembershipProvider::key($principal, $tenantB)] = true;
        $decision = $manager->decide($request);

        $this->assertSame(AuthorizationOutcome::DENIED, $decision->outcome);
        $this->assertSame('tenant_membership_denied', $decision->reasonCode);
        $this->assertSame(2, $membership->calls);
        $this->assertSame(0, $lookups->count);
    }

    public function testStrictMultitenancyAllowsGlobalAndResourceLessChecksOnlyAfterMembership(): void
    {
        $principal = new AuthorizationPrincipal('user', 'alice', 'app', 'v1');
        $tenant = new TenantReference('text', 'tenant-a');
        $membership = new \GouveaTech\Authorization\Tests\Support\ArrayTenantMembershipProvider();
        $membership->memberships[\GouveaTech\Authorization\Tests\Support\ArrayTenantMembershipProvider::key($principal, $tenant)] = true;
        $permissions = $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]);
        $manager = new AuthorizationManager(
            new EmptyRoles(),
            $permissions,
            AuthorizationTenantMode::STRICT_MULTITENANT,
            $membership,
        );
        $context = new AuthorizationContext($tenant);

        $this->assertSame(AuthorizationOutcome::GRANTED, $manager->decide($this->request(
            principal: $principal,
            context: $context,
            resource: new AuthorizationResource('catalog', 'countries', scope: AuthorizationResourceScope::GLOBAL),
        ))->outcome);
        $this->assertSame(AuthorizationOutcome::GRANTED, $manager->decide($this->request(
            principal: $principal,
            context: $context,
        ))->outcome);
        $this->assertSame('tenant_boundary_denied', $manager->decide($this->request(
            principal: $principal,
            context: $context,
            resource: new AuthorizationResource('document', 'missing-tenant-metadata'),
        ))->reasonCode);
    }

    public function testStrictCrossTenantExceptionStillRequiresContextMembershipAndPermission(): void
    {
        $principal = new AuthorizationPrincipal('user', 'alice', 'app', 'v1');
        $contextTenant = new TenantReference('text', 'tenant-a');
        $resourceTenant = new TenantReference('text', 'tenant-b');
        $membership = new \GouveaTech\Authorization\Tests\Support\ArrayTenantMembershipProvider();
        $membership->memberships[\GouveaTech\Authorization\Tests\Support\ArrayTenantMembershipProvider::key($principal, $contextTenant)] = true;
        $crossTenant = new class implements CrossTenantAuthorizationInterface {
            public function allows(AuthorizationRequest $request): bool
            {
                return true;
            }
        };
        $request = $this->request(
            principal: $principal,
            context: new AuthorizationContext($contextTenant),
            resource: new AuthorizationResource('document', 'd1', null, $resourceTenant),
        );
        $manager = new AuthorizationManager(
            new EmptyRoles(),
            $this->permissions(),
            AuthorizationTenantMode::STRICT_MULTITENANT,
            $membership,
            crossTenantAuthorization: $crossTenant,
        );
        $this->assertSame(AuthorizationOutcome::DENIED, $manager->decide($request)->outcome);

        $granting = new AuthorizationManager(
            new EmptyRoles(),
            $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]),
            AuthorizationTenantMode::STRICT_MULTITENANT,
            $membership,
            crossTenantAuthorization: $crossTenant,
        );
        $this->assertSame(AuthorizationOutcome::GRANTED, $granting->decide($request)->outcome);

        $membership->memberships = [];
        $this->assertSame('tenant_membership_denied', $granting->decide($request)->reasonCode);
    }

    public function testTenantMembershipProviderFailureIsUnavailable(): void
    {
        $membership = new \GouveaTech\Authorization\Tests\Support\ArrayTenantMembershipProvider();
        $membership->fail = true;
        $manager = new AuthorizationManager(
            new EmptyRoles(),
            $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]),
            AuthorizationTenantMode::STRICT_MULTITENANT,
            $membership,
        );
        $decision = $manager->decide($this->request(context: new AuthorizationContext(new TenantReference('text', 'tenant-a'))));

        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $decision->outcome);
        $this->assertSame('authorization_provider_failure', $decision->reasonCode);
    }

    public function testGlobalResourceCannotCarryTenantMetadata(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new AuthorizationResource(
            'catalog',
            'countries',
            tenant: new TenantReference('text', 'tenant-a'),
            scope: AuthorizationResourceScope::GLOBAL,
        );
    }

    public function testDecisionOutcomeKeepsDeniedAndUnavailableExplicitWithoutAmbiguousPredicate(): void
    {
        $denied = AuthorizationDecision::denied();
        $unavailable = AuthorizationDecision::unavailable();

        $this->assertSame(AuthorizationOutcome::DENIED, $denied->outcome);
        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $unavailable->outcome);
        $this->assertTrue($unavailable->isUnavailable());
        $this->assertFalse($denied->isGranted());
        $this->assertFalse($unavailable->isGranted());
    }

    public function testBatchPermissionProviderIsCalledOnceAndDenyStillOverridesGrant(): void
    {
        $provider = new class implements PermissionAssignmentProviderInterface, BatchPermissionAssignmentProviderInterface {
            public int $singleRoleCalls = 0;
            public int $batchCalls = 0;
            public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                return [];
            }
            public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                $this->singleRoleCalls++;
                return [AuthorizationVote::GRANT];
            }
            public function roleVotesForRoles(array $roles, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): array
            {
                $this->batchCalls++;
                return ['editor' => [AuthorizationVote::GRANT, AuthorizationVote::DENY], 'reviewer' => []];
            }
        };
        $manager = new AuthorizationManager(new FixedRoles('editor', 'reviewer'), $provider, AuthorizationTenantMode::SINGLE_TENANT);
        $decision = $manager->decide($this->request());

        $this->assertSame(AuthorizationOutcome::DENIED, $decision->outcome);
        $this->assertSame(1, $provider->batchCalls);
        $this->assertSame(0, $provider->singleRoleCalls);
    }

    public function testBatchProviderExceptionBecomesUnavailable(): void
    {
        $provider = new class implements PermissionAssignmentProviderInterface, BatchPermissionAssignmentProviderInterface {
            public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                return [];
            }
            public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                return [];
            }
            public function roleVotesForRoles(array $roles, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): array
            {
                throw new RuntimeException('batch provider failure');
            }
        };
        $decision = (new AuthorizationManager(new FixedRoles('editor'), $provider, AuthorizationTenantMode::SINGLE_TENANT))->decide($this->request());

        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $decision->outcome);
    }

    public function testCrossTenantExceptionAloneNeverGrantsAndFailuresNeverGrant(): void
    {
        $context = new AuthorizationContext(new TenantReference('text', 'a'));
        $resource = new AuthorizationResource('document', 'd1', null, new TenantReference('text', 'b'));
        $always = new class implements CrossTenantAuthorizationInterface {
            public function allows(AuthorizationRequest $request): bool
            {
                return true;
            }
        };
        $decision = $this->manager(new EmptyRoles(), $this->permissions(), crossTenant: $always)->decide($this->request(context: $context, resource: $resource));
        $this->assertSame('default_deny', $decision->reasonCode);

        $broken = new class implements CrossTenantAuthorizationInterface {
            public function allows(AuthorizationRequest $request): bool
            {
                throw new RuntimeException('resolver down');
            }
        };
        $granting = $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]);
        $decision = $this->manager(new EmptyRoles(), $granting, crossTenant: $broken)->decide($this->request(context: $context, resource: $resource));
        $this->assertTrue($decision->isUnavailable());
    }

    public function testCrossTenantApprovalDoesNotOverrideAnExplicitDenial(): void
    {
        $context = new AuthorizationContext(new TenantReference('text', 'a'));
        $resource = new AuthorizationResource('document', 'd1', null, new TenantReference('text', 'b'));
        $always = new class implements CrossTenantAuthorizationInterface {
            public function allows(AuthorizationRequest $request): bool
            {
                return true;
            }
        };
        $permissions = $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT, AuthorizationVote::DENY]);
        $decision = $this->manager(new EmptyRoles(), $permissions, crossTenant: $always)->decide($this->request(context: $context, resource: $resource));
        $this->assertSame('explicit_denial', $decision->reasonCode);
    }

    public function testTenantBoundaryRunsBeforeAnyProviderIsConsulted(): void
    {
        $touched = new Counter();
        $permissions = $this->permissions(direct: static function () use ($touched): array {
            $touched->count++;
            return [AuthorizationVote::GRANT];
        });
        $context = new AuthorizationContext(new TenantReference('text', 'a'));
        $resource = new AuthorizationResource('document', 'd1', null, new TenantReference('text', 'b'));
        $this->manager(new EmptyRoles(), $permissions)->decide($this->request(context: $context, resource: $resource));
        $this->assertSame(0, $touched->count);
    }

    public function testTenantVetoCannotBeOutvotedByAGate(): void
    {
        $gate = new AuthorizationGate(new PermissionName('documents.read'), static fn (): AuthorizationVote => AuthorizationVote::GRANT);
        $context = new AuthorizationContext(new TenantReference('text', 'a'));
        $resource = new AuthorizationResource('document', 'd1', null, new TenantReference('text', 'b'));
        $decision = $this->manager(new EmptyRoles(), $this->permissions(), [$gate])->decide($this->request(context: $context, resource: $resource));
        $this->assertSame('tenant_boundary_denied', $decision->reasonCode);
    }

    public function testWorkerReuseAndFiberInterleavingKeepTenantsApart(): void
    {
        $roles = new class implements RoleAssignmentProviderInterface {
            public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
            {
                Fiber::suspend();
                return [new RoleName($principal->identifier)];
            }
        };
        $permissions = new class implements PermissionAssignmentProviderInterface {
            public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                return [];
            }
            public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                Fiber::suspend();
                return [$role->value === 'alice' && $context->attribute('shard') === 'one' ? AuthorizationVote::GRANT : AuthorizationVote::ABSTAIN];
            }
        };
        $manager = $this->manager($roles, $permissions);
        $jobs = [];
        foreach (['alice' => 'one', 'bob' => 'one', 'alice ' => 'two'] as $identifier => $shard) {
            $identifier = rtrim($identifier);
            $request = $this->request(
                principal: new AuthorizationPrincipal('user', $identifier, 'app', 'v1'),
                context: new AuthorizationContext(null, null, ['shard' => $shard]),
            );
            $jobs[$identifier . ':' . $shard] = new Fiber(static fn (): bool => $manager->allows($request));
        }
        foreach ($jobs as $job) {
            $job->start();
        }
        for ($round = 0; $round < 3; $round++) {
            foreach (array_reverse($jobs, true) as $job) {
                if ($job->isSuspended()) {
                    $job->resume();
                }
            }
        }
        $this->assertTrue($jobs['alice:one']->getReturn());
        $this->assertFalse($jobs['bob:one']->getReturn());
        $this->assertFalse($jobs['alice:two']->getReturn());
    }

    // ---------------------------------------------------------------- audit

    public function testDeniedAndUnavailableOutcomesAreAuditedWithoutIdentifiers(): void
    {
        $hook = new class implements AuthorizationAuditHookInterface {
            /** @var list<AuthorizationAuditEvent> */
            public array $events = [];
            public function record(AuthorizationAuditEvent $event): void
            {
                $this->events[] = $event;
            }
        };
        $permissions = $this->permissions(direct: static function (): array {
            throw new RuntimeException('secret-token-123');
        });
        $manager = new AuthorizationManager(
            new EmptyRoles(),
            $permissions,
            AuthorizationTenantMode::SINGLE_TENANT,
            auditHook: $hook,
        );
        $manager->decide($this->request(principal: new AuthorizationPrincipal('user', 'secret-user', 'app', 'v1')));
        $this->assertCount(1, $hook->events);
        $this->assertSame('authorization_provider_failure', $hook->events[0]->reasonCode);
        $this->assertStringNotContainsString('secret', print_r($hook->events[0], true));
    }

    public function testAuditHookThrowingAnErrorTurnsAnyOutcomeIntoUnavailable(): void
    {
        $hook = new class implements AuthorizationAuditHookInterface {
            public function record(AuthorizationAuditEvent $event): void
            {
                throw new \TypeError('sink down');
            }
        };
        $granting = $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]);
        $manager = new AuthorizationManager(
            new EmptyRoles(),
            $granting,
            AuthorizationTenantMode::SINGLE_TENANT,
            auditHook: $hook,
        );
        $this->assertTrue($manager->decide($this->request())->isUnavailable());
        $this->assertFalse($manager->allows($this->request()));
    }

    // ---------------------------------------------------------------- PSR-15 middleware

    public function testManagerThatThrowsYieldsGeneric503AndNeverReachesHandler(): void
    {
        $manager = new class implements AuthorizationManagerInterface {
            public function decide(AuthorizationRequest $request): AuthorizationDecision
            {
                throw new RuntimeException('database password=hunter2');
            }
            public function allows(AuthorizationRequest $request): bool
            {
                return false;
            }
        };
        [$response, $handler] = $this->runMiddleware($manager, $this->identityRequest());
        $this->assertSame(503, $response->getStatusCode());
        $this->assertFalse($handler->called);
        $this->assertStringNotContainsString('hunter2', (string) $response->getBody());
    }

    /** @return iterable<string, array{mixed}> */
    public static function spoofedIdentityAttributes(): iterable
    {
        yield 'string' => ['user:admin'];
        yield 'array' => [['subject' => 'user', 'identifier' => 'admin', 'context' => 'app', 'version' => 'v1']];
        yield 'object' => [(object) ['subject' => 'user', 'identifier' => 'admin', 'context' => 'app', 'version' => 'v1']];
        yield 'true' => [true];
    }

    #[DataProvider('spoofedIdentityAttributes')]
    public function testOnlyAnAuthenticatedIdentityInstanceCanStartAnAuthorizationCheck(mixed $spoofed): void
    {
        $granting = $this->manager(new EmptyRoles(), $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]));
        $request = (new ServerRequest('GET', '/admin?identifier=admin', [], null, '1.1', ['REMOTE_ADDR' => '203.0.113.9']))
            ->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, $spoofed);
        [$response, $handler] = $this->runMiddleware($granting, $request);
        $this->assertSame(302, $response->getStatusCode());
        $this->assertFalse($handler->called);
    }

    public function testClientControlledHeadersAndQueryNeverEstablishIdentityOrTenant(): void
    {
        $granting = $this->manager(new EmptyRoles(), $this->permissions(direct: static fn (): array => [AuthorizationVote::GRANT]));
        $request = (new ServerRequest('GET', '/admin?tenant=a&user=admin', ['X-Tenant' => 'a', 'X-User' => 'admin', 'Authorization' => 'Bearer admin']))
            ->withParsedBody(['identifier' => 'admin', 'tenant' => 'a'])
            ->withCookieParams(['identity' => 'admin']);
        [$response, $handler] = $this->runMiddleware($granting, $request);
        $this->assertSame(302, $response->getStatusCode());
        $this->assertFalse($handler->called);
    }

    public function testResolverRaisingAnErrorIsSanitizedAs503(): void
    {
        $resolver = new class implements \GouveaTech\Authorization\Contract\AuthorizationRequestResolverInterface {
            public function resolve(ServerRequestInterface $request, PermissionName $permission): ?AuthorizationRequest
            {
                throw new \TypeError('dsn=mysql://root:pw@db');
            }
        };
        $factory = new Psr17Factory();
        $middleware = new AuthorizationMiddleware(
            $this->manager(new EmptyRoles(), $this->permissions()),
            $resolver,
            new PermissionName('documents.read'),
            $factory,
            $factory,
            new SessionLoginRedirectResponder($factory, '/login'),
        );
        $handler = new RecordingHandler($factory);
        $response = $middleware->process($this->identityRequest(), $handler);
        $this->assertSame(503, $response->getStatusCode());
        $this->assertFalse($handler->called);
        $this->assertStringNotContainsString('pw@', (string) $response->getBody());
    }

    public function testRealAuthenticationMiddlewareFeedsAuthorizationAndDeniedRequestsStopThere(): void
    {
        $factory = new Psr17Factory();
        $identity = new AuthenticatedIdentity('user', 'alice', 'app', 'v1');
        $service = $this->createStub(AuthenticationServiceInterface::class);
        $service->method('currentIdentity')->willReturn($identity);
        $container = (new Container())->instance(AuthenticationServiceInterface::class, $service);
        $contextResolver = new class implements AuthenticationContextResolverInterface {
            public function resolveContext(ServerRequestInterface $request): string
            {
                return 'app';
            }
        };
        $authentication = new AuthenticationMiddleware($container, $factory, $factory, new SessionConfiguration(), $contextResolver);
        $session = $this->createStub(SessionManagerInterface::class);

        $build = function (AuthorizationVote $vote) use ($factory, $authentication): array {
            $manager = $this->manager(new EmptyRoles(), $this->permissions(direct: static fn (): array => [$vote]));
            $authorization = new AuthorizationMiddleware(
                $manager,
                new AuthenticationAuthorizationRequestResolver(),
                new PermissionName('documents.read'),
                $factory,
                $factory,
                new SessionLoginRedirectResponder($factory, '/login'),
            );
            $handler = new RecordingHandler($factory);
            $terminal = new class($authorization, $handler) implements RequestHandlerInterface {
                public function __construct(private AuthorizationMiddleware $middleware, private RecordingHandler $next)
                {
                }
                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    return $this->middleware->process($request, $this->next);
                }
            };
            return [$authentication, $terminal, $handler];
        };

        $request = (new ServerRequest('GET', '/documents'))
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, $session)
            ->withCookieParams(['GOUVEATECHSESSID' => 'opaque']);

        [$authn, $terminal, $handler] = $build(AuthorizationVote::GRANT);
        $this->assertSame(200, $authn->process($request, $terminal)->getStatusCode());
        $this->assertTrue($handler->called);

        [$authn, $terminal, $handler] = $build(AuthorizationVote::DENY);
        $this->assertSame(403, $authn->process($request, $terminal)->getStatusCode());
        $this->assertFalse($handler->called);

        [$authn, $terminal, $handler] = $build(AuthorizationVote::GRANT);
        $anonymous = (new ServerRequest('GET', '/documents'))->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, $session);
        $response = $authn->process($anonymous, $terminal);
        $this->assertSame(303, $response->getStatusCode());
        $this->assertSame('/login', $response->getHeaderLine('Location'));
        $this->assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        $this->assertSame('', $response->getHeaderLine('WWW-Authenticate'));
        $this->assertFalse($handler->called);
    }

    // ---------------------------------------------------------------- helpers

    /** @param list<AuthorizationPolicyInterface> $policies */
    private function manager(
        RoleAssignmentProviderInterface $roles,
        PermissionAssignmentProviderInterface $permissions,
        array $policies = [],
        ?RoleHierarchy $hierarchy = null,
        ?CrossTenantAuthorizationInterface $crossTenant = null,
    ): AuthorizationManager {
        return new AuthorizationManager(
            $roles,
            $permissions,
            AuthorizationTenantMode::SINGLE_TENANT,
            policies: $policies,
            roleHierarchy: $hierarchy,
            crossTenantAuthorization: $crossTenant,
        );
    }

    private function request(
        ?AuthorizationPrincipal $principal = null,
        string $permission = 'documents.read',
        ?AuthorizationContext $context = null,
        ?AuthorizationResource $resource = null,
    ): AuthorizationRequest {
        return new AuthorizationRequest(
            $principal ?? new AuthorizationPrincipal('user', 'alice', 'app', 'v1'),
            new PermissionName($permission),
            $context ?? new AuthorizationContext(),
            $resource,
        );
    }

    private function permissions(?\Closure $direct = null, ?\Closure $role = null): PermissionAssignmentProviderInterface
    {
        return new class($direct, $role) implements PermissionAssignmentProviderInterface {
            public function __construct(private readonly ?\Closure $direct, private readonly ?\Closure $role)
            {
            }
            /** @return iterable<mixed> */
            public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                /** @var iterable<AuthorizationVote> */
                return $this->direct === null ? [] : ($this->direct)();
            }
            /** @return iterable<mixed> */
            public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                /** @var iterable<AuthorizationVote> */
                return $this->role === null ? [] : ($this->role)($role);
            }
        };
    }

    private function identityRequest(): ServerRequestInterface
    {
        return (new ServerRequest('GET', '/documents'))
            ->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, new AuthenticatedIdentity('user', 'alice', 'app', 'v1'));
    }

    /** @return array{ResponseInterface, RecordingHandler} */
    private function runMiddleware(AuthorizationManagerInterface $manager, ServerRequestInterface $request): array
    {
        $factory = new Psr17Factory();
        $middleware = new AuthorizationMiddleware(
            $manager,
            new AuthenticationAuthorizationRequestResolver(),
            new PermissionName('documents.read'),
            $factory,
            $factory,
            new SessionLoginRedirectResponder($factory, '/login'),
        );
        $handler = new RecordingHandler($factory);
        return [$middleware->process($request, $handler), $handler];
    }
}

final class RecordingHandler implements RequestHandlerInterface
{
    public bool $called = false;

    public function __construct(private readonly Psr17Factory $factory)
    {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $this->called = true;
        return $this->factory->createResponse(200);
    }
}

final class Counter
{
    public int $count = 0;
}

final class EmptyRoles implements RoleAssignmentProviderInterface
{
    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        return [];
    }
}

final class FixedRoles implements RoleAssignmentProviderInterface
{
    /** @var list<string> */
    private array $names;

    public function __construct(string ...$names)
    {
        $this->names = array_values($names);
    }

    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        foreach ($this->names as $name) {
            yield new RoleName($name);
        }
    }
}
