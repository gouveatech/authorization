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
use GouveaTech\Authorization\Contract\BatchPermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\CrossTenantAuthorizationInterface;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\TenantMembershipProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationDecision;
use GouveaTech\Authorization\Decision\AuthorizationOutcome;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Http\AuthenticationAuthorizationRequestResolver;
use GouveaTech\Authorization\Http\AuthorizationMiddleware;
use GouveaTech\Authorization\Http\SessionLoginRedirectResponder;
use GouveaTech\Authorization\Http\WwwAuthenticateResponder;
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
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\SessionManagerInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use RuntimeException;

/**
 * Independent final audit (GT-FRAMEWORK-007-REAUDIT-002) of the FIX-001 surface: strict tenancy, the batch
 * provider and the HTTP edge. Every test pins one identified risk and none duplicates an earlier case.
 */
final class StrictTenancyBatchAndHttpAuditTest extends TestCase
{
    // ---------------------------------------------------------------- strict tenancy

    public function testMembershipIsAskedOnlyAboutTheContextTenantNeverTheResourceTenant(): void
    {
        $membership = new RecordingMembership(['user:alice:app@integer:1']);
        $crossTenant = new class implements CrossTenantAuthorizationInterface {
            public function allows(AuthorizationRequest $request): bool
            {
                return true;
            }
        };
        $manager = $this->strict($membership, $this->grantingPermissions(), crossTenant: $crossTenant);

        $decision = $manager->decide($this->request(
            context: new AuthorizationContext($this->tenant(1)),
            resource: new AuthorizationResource('document', '9', tenant: $this->tenant(2)),
        ));

        $this->assertTrue($decision->isGranted());
        $this->assertSame(['integer:1'], $membership->askedTenants);
    }

    public function testMembershipFailureStopsEverythingBeforeProvidersCallbacksAndPolicies(): void
    {
        $membership = new RecordingMembership([]);
        $calls = new Counter();
        $crossTenant = new class($calls) implements CrossTenantAuthorizationInterface {
            public function __construct(private readonly Counter $calls)
            {
            }
            public function allows(AuthorizationRequest $request): bool
            {
                $this->calls->count++;
                return true;
            }
        };
        $gate = new AuthorizationGate(new PermissionName('documents.read'), static function () use ($calls): AuthorizationVote {
            $calls->count++;
            return AuthorizationVote::GRANT;
        });
        $roles = new CountingRoles();
        $manager = $this->strict($membership, $this->grantingPermissions($calls), $roles, [$gate], $crossTenant);

        $decision = $manager->decide($this->request(
            context: new AuthorizationContext($this->tenant(1)),
            resource: new AuthorizationResource('document', '9', tenant: $this->tenant(2)),
        ));

        $this->assertSame('tenant_membership_denied', $decision->reasonCode);
        $this->assertSame(0, $calls->count);
        $this->assertSame(0, $roles->lookups);
    }

    public function testIntegerAndTextTenantWithTheSameDigitsAreDifferentCompanies(): void
    {
        $membership = new RecordingMembership(['user:alice:app@integer:1']);
        $manager = $this->strict($membership, $this->grantingPermissions());

        $integer = $manager->decide($this->request(context: new AuthorizationContext($this->tenant(1))));
        $text = $manager->decide($this->request(context: new AuthorizationContext(new TenantReference('text', '1'))));

        $this->assertTrue($integer->isGranted());
        $this->assertSame('tenant_membership_denied', $text->reasonCode);
    }

    public function testClientChosenTenantIsHarmlessBecauseMembershipIsProvedOnEveryRequest(): void
    {
        $membership = new RecordingMembership(['user:alice:app@integer:1']);
        $manager = $this->strict($membership, $this->grantingPermissions());

        $outcomes = [];
        foreach ([1, 2, 1, 3, 2] as $claimed) {
            $outcomes[] = $manager->decide($this->request(context: new AuthorizationContext($this->tenant($claimed))))->outcome;
        }

        $this->assertSame([
            AuthorizationOutcome::GRANTED,
            AuthorizationOutcome::DENIED,
            AuthorizationOutcome::GRANTED,
            AuthorizationOutcome::DENIED,
            AuthorizationOutcome::DENIED,
        ], $outcomes);
        $this->assertCount(5, $membership->askedTenants);
    }

    public function testFibersWithSuspendedMembershipLookupsNeverShareTenantState(): void
    {
        $membership = new SuspendingMembership(['user:alice:app@integer:1', 'user:bob:app@integer:2']);
        $manager = $this->strict($membership, $this->grantingPermissions());
        $alice = new AuthorizationPrincipal('user', 'alice', 'app', 'v1');
        $bob = new AuthorizationPrincipal('user', 'bob', 'app', 'v1');

        $aliceResult = new DecisionBox();
        $bobResult = new DecisionBox();
        $first = new Fiber(function () use ($manager, $alice, $aliceResult): void {
            $aliceResult->decision = $manager->decide($this->request($alice, context: new AuthorizationContext($this->tenant(2))));
        });
        $second = new Fiber(function () use ($manager, $bob, $bobResult): void {
            $bobResult->decision = $manager->decide($this->request($bob, context: new AuthorizationContext($this->tenant(2))));
        });
        $first->start();
        $second->start();
        $second->resume();
        $first->resume();

        $this->assertSame('tenant_membership_denied', $aliceResult->decision?->reasonCode);
        $this->assertTrue($bobResult->decision?->isGranted());
    }

    public function testGlobalResourceNeverConsultsTheCrossTenantCallbackButStillNeedsMembership(): void
    {
        $calls = new Counter();
        $crossTenant = new class($calls) implements CrossTenantAuthorizationInterface {
            public function __construct(private readonly Counter $calls)
            {
            }
            public function allows(AuthorizationRequest $request): bool
            {
                $this->calls->count++;
                return true;
            }
        };
        $global = new AuthorizationResource('plan', 'pro', scope: AuthorizationResourceScope::GLOBAL);

        $member = $this->strict(new RecordingMembership(['user:alice:app@integer:1']), $this->grantingPermissions(), crossTenant: $crossTenant);
        $stranger = $this->strict(new RecordingMembership([]), $this->grantingPermissions(), crossTenant: $crossTenant);
        $context = new AuthorizationContext($this->tenant(1));

        $this->assertTrue($member->decide($this->request(context: $context, resource: $global))->isGranted());
        $this->assertSame('tenant_membership_denied', $stranger->decide($this->request(context: $context, resource: $global))->reasonCode);
        $this->assertSame(0, $calls->count);
    }

    public function testMembershipProviderInSingleTenantModeIsRefusedInsteadOfSilentlyIgnored(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new AuthorizationManager(
            new CountingRoles(),
            $this->grantingPermissions(),
            AuthorizationTenantMode::SINGLE_TENANT,
            new RecordingMembership([]),
        );
    }

    public function testMembershipProviderErrorsOfAnyKindAreUnavailableAndOnlyTheClassIsAudited(): void
    {
        $audit = new class implements AuthorizationAuditHookInterface {
            /** @var list<AuthorizationAuditEvent> */
            public array $events = [];
            public function record(AuthorizationAuditEvent $event): void
            {
                $this->events[] = $event;
            }
        };
        $throwing = new class implements TenantMembershipProviderInterface {
            public function belongsTo(AuthorizationPrincipal $principal, TenantReference $tenant): bool
            {
                throw new \TypeError('secret-tenant-value-' . $tenant->value);
            }
        };
        $manager = new AuthorizationManager(
            new CountingRoles(),
            $this->grantingPermissions(),
            AuthorizationTenantMode::STRICT_MULTITENANT,
            $throwing,
            auditHook: $audit,
        );

        $decision = $manager->decide($this->request(context: new AuthorizationContext($this->tenant(7))));

        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $decision->outcome);
        $this->assertSame([\TypeError::class], array_map(static fn (AuthorizationAuditEvent $event): ?string => $event->failureType, $audit->events));
        $this->assertSame(['tenant_membership'], $audit->events[0]->ruleNames);
        $this->assertStringNotContainsString('secret-tenant-value', serialize($audit->events[0]->ruleNames) . $audit->events[0]->reasonCode);
    }

    public function testOwnerOfTheSameLocalIdInAnotherCompanyIsNotTheOwner(): void
    {
        $membership = new RecordingMembership(['user:alice:app@integer:1', 'user:alice:app@integer:2']);
        $owners = new ResourceOwnershipPolicy([new PermissionName('documents.read')]);
        $manager = $this->strict($membership, $this->grantingPermissions(), policies: [$owners]);
        $resourceInTwo = static fn (?TenantReference $ownerTenant): AuthorizationResource => new AuthorizationResource(
            'document',
            '9',
            new PrincipalReference('user', 'alice', 'app', $ownerTenant),
            new TenantReference('integer', '2'),
        );

        $own = $manager->decide($this->request(context: new AuthorizationContext($this->tenant(2)), resource: $resourceInTwo($this->tenant(2))));
        $foreign = $manager->decide($this->request(context: new AuthorizationContext($this->tenant(2)), resource: $resourceInTwo($this->tenant(1))));
        $untagged = $manager->decide($this->request(context: new AuthorizationContext($this->tenant(2)), resource: $resourceInTwo(null)));

        $this->assertTrue($own->isGranted());
        $this->assertSame('explicit_denial', $foreign->reasonCode);
        $this->assertSame('explicit_denial', $untagged->reasonCode);
    }

    // ---------------------------------------------------------------- batch provider

    public function testBatchProviderReceivesTheDeduplicatedEffectiveRolesInDiscoveryOrderExactlyOnce(): void
    {
        $permissions = new RecordingBatchPermissions();
        $roles = new CountingRoles('editor', 'viewer', 'editor', 'admin', 'viewer');
        $hierarchy = new RoleHierarchy(['editor' => ['viewer'], 'admin' => ['editor', 'viewer', 'root']]);
        $manager = new AuthorizationManager($roles, $permissions, AuthorizationTenantMode::SINGLE_TENANT, roleHierarchy: $hierarchy);

        $manager->decide($this->request());

        $this->assertSame(1, $permissions->batchCalls);
        $this->assertSame(0, $permissions->perRoleCalls);
        $this->assertSame([['editor', 'viewer', 'admin', 'root']], $permissions->receivedRoles);
    }

    public function testBatchProviderIsSkippedWhenThePrincipalHasNoRoles(): void
    {
        $permissions = new RecordingBatchPermissions();
        $manager = new AuthorizationManager(new CountingRoles(), $permissions, AuthorizationTenantMode::SINGLE_TENANT);

        $manager->decide($this->request());

        $this->assertSame(0, $permissions->batchCalls);
        $this->assertSame(1, $permissions->directCalls);
    }

    /**
     * @param list<AuthorizationVote> $direct
     * @param list<AuthorizationVote> $batch
     */
    #[DataProvider('equivalentVoteSets')]
    public function testBatchAndPerRoleProvidersReachTheSameDecisionForTheSameData(array $direct, array $batch): void
    {
        // Same votes, delivered by the per-role port (all on the second role) and by the batch port.
        $perRole = new RecordingPerRolePermissions($direct, ['second' => $batch]);
        $batched = new RecordingBatchPermissions($direct, $batch);
        $roles = new CountingRoles('first', 'second', 'third');

        $individual = (new AuthorizationManager($roles, $perRole, AuthorizationTenantMode::SINGLE_TENANT))->decide($this->request());
        $grouped = (new AuthorizationManager($roles, $batched, AuthorizationTenantMode::SINGLE_TENANT))->decide($this->request());

        $this->assertSame($individual->outcome, $grouped->outcome);
        $this->assertSame($individual->reasonCode, $grouped->reasonCode);
    }

    /** @return iterable<string, array{list<AuthorizationVote>, list<AuthorizationVote>}> */
    public static function equivalentVoteSets(): iterable
    {
        $grant = AuthorizationVote::GRANT;
        $deny = AuthorizationVote::DENY;
        $abstain = AuthorizationVote::ABSTAIN;

        yield 'nothing' => [[], []];
        yield 'only abstentions' => [[$abstain], [$abstain, $abstain]];
        yield 'role grant' => [[], [$grant]];
        yield 'role grant then role deny' => [[], [$grant, $deny]];
        yield 'role deny then role grant' => [[], [$deny, $grant]];
        yield 'direct grant, role deny' => [[$grant], [$deny]];
        yield 'direct deny, role grant' => [[$deny], [$grant]];
        yield 'direct grant, role abstain' => [[$grant], [$abstain]];
    }

    /** @param array<mixed> $batchOutput */
    #[DataProvider('malformedBatchOutputs')]
    public function testMalformedOrIncompleteBatchOutputIsUnavailableAndNeverGrants(array $batchOutput): void
    {
        $permissions = new RecordingBatchPermissions([], [], $batchOutput);
        $manager = new AuthorizationManager(new CountingRoles('editor', 'viewer'), $permissions, AuthorizationTenantMode::SINGLE_TENANT);

        $decision = $manager->decide($this->request());

        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $decision->outcome);
        $this->assertSame('authorization_provider_failure', $decision->reasonCode);
    }

    /** @return iterable<string, array{array<mixed>}> */
    public static function malformedBatchOutputs(): iterable
    {
        $grant = AuthorizationVote::GRANT;
        yield 'empty answer' => [[]];
        yield 'one requested role omitted' => [['editor' => [$grant]]];
        yield 'omitted role hides a deny' => [['viewer' => [$grant]]];
        yield 'unrequested extra role' => [['editor' => [$grant], 'viewer' => [], 'admin' => []]];
        yield 'right count, wrong role' => [['editor' => [$grant], 'admin' => []]];
        yield 'positional list instead of a map' => [[[$grant], []]];
        yield 'entry is not iterable' => [['editor' => $grant, 'viewer' => []]];
        yield 'null entry' => [['editor' => null, 'viewer' => []]];
        yield 'grant followed by a string' => [['editor' => [$grant, 'GRANT'], 'viewer' => []]];
        yield 'nested list of votes' => [['editor' => [[$grant]], 'viewer' => []]];
        yield 'boolean vote' => [['editor' => [true], 'viewer' => []]];
        yield 'a foreign enum' => [['editor' => [AuthorizationOutcome::GRANTED], 'viewer' => []]];
        yield 'grant then exception' => [['editor' => (static function (): \Generator {
            yield AuthorizationVote::GRANT;
            throw new RuntimeException('batch backend down');
        })(), 'viewer' => []]];
    }

    public function testCompleteAnswerWithLegitimatelyEmptyRolesIsAcceptedAndAbstentionStillDenies(): void
    {
        $permissions = new RecordingBatchPermissions([], [], ['editor' => [], 'viewer' => []]);
        $manager = new AuthorizationManager(new CountingRoles('editor', 'viewer'), $permissions, AuthorizationTenantMode::SINGLE_TENANT);

        $decision = $manager->decide($this->request());

        $this->assertSame(AuthorizationOutcome::DENIED, $decision->outcome);
        $this->assertSame('default_deny', $decision->reasonCode);
    }

    public function testDenyOnAnyCoveredRoleOverridesGrantsOnTheOthers(): void
    {
        $permissions = new RecordingBatchPermissions([], [], [
            'editor' => [AuthorizationVote::GRANT],
            'viewer' => [AuthorizationVote::DENY],
        ]);
        $manager = new AuthorizationManager(new CountingRoles('editor', 'viewer'), $permissions, AuthorizationTenantMode::SINGLE_TENANT);

        $this->assertSame('explicit_denial', $manager->decide($this->request())->reasonCode);
        $this->assertSame(1, $permissions->batchCalls);
    }

    public function testVoteBudgetIsSharedByDirectBatchAndPolicyVotes(): void
    {
        $abstain = AuthorizationVote::ABSTAIN;
        $make = static fn (int $direct, int $batch): array => [
            new RecordingBatchPermissions(array_fill(0, $direct, $abstain), array_fill(0, $batch, $abstain)),
        ];

        [$exactly] = $make(24, 1000);
        [$onePast] = $make(25, 1000);
        $this->assertSame('default_deny', $this->decideWith($exactly)->reasonCode);
        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $this->decideWith($onePast)->outcome);

        $gate = new AuthorizationGate(new PermissionName('documents.read'), static fn (): AuthorizationVote => AuthorizationVote::GRANT);
        [$full] = $make(0, 1024);
        $withGate = new AuthorizationManager(new CountingRoles('editor'), $full, AuthorizationTenantMode::SINGLE_TENANT, policies: [$gate]);
        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $withGate->decide($this->request())->outcome);
    }

    public function testBatchDenyThatArrivesBeforeABackendFailureStillNeverBecomesAGrantOrAPartialDenial(): void
    {
        $permissions = new RecordingBatchPermissions([], [], ['editor' => (static function (): \Generator {
            yield AuthorizationVote::DENY;
            throw new RuntimeException('partial result');
        })()]);
        $manager = new AuthorizationManager(new CountingRoles('editor'), $permissions, AuthorizationTenantMode::SINGLE_TENANT);

        $decision = $manager->decide($this->request());

        $this->assertFalse($decision->isGranted());
        $this->assertSame(AuthorizationOutcome::UNAVAILABLE, $decision->outcome);
    }

    public function testBatchProviderSharedByInterleavedFibersKeepsPrincipalsApart(): void
    {
        $provider = new class implements BatchPermissionAssignmentProviderInterface, PermissionAssignmentProviderInterface {
            public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                return [];
            }
            public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                throw new \LogicException('The batch port must be used.');
            }
            public function roleVotesForRoles(array $roles, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): array
            {
                Fiber::suspend();
                return ['editor' => [$principal->identifier === 'alice' ? AuthorizationVote::GRANT : AuthorizationVote::DENY]];
            }
        };
        $manager = new AuthorizationManager(new CountingRoles('editor'), $provider, AuthorizationTenantMode::SINGLE_TENANT);
        $alice = new AuthorizationPrincipal('user', 'alice', 'app', 'v1');
        $bob = new AuthorizationPrincipal('user', 'bob', 'app', 'v1');

        $aliceResult = new DecisionBox();
        $bobResult = new DecisionBox();
        $first = new Fiber(function () use ($manager, $alice, $aliceResult): void {
            $aliceResult->decision = $manager->decide($this->request($alice));
        });
        $second = new Fiber(function () use ($manager, $bob, $bobResult): void {
            $bobResult->decision = $manager->decide($this->request($bob));
        });
        $first->start();
        $second->start();
        $second->resume();
        $first->resume();

        $this->assertTrue($aliceResult->decision?->isGranted());
        $this->assertSame('explicit_denial', $bobResult->decision?->reasonCode);
    }

    public function testPerRoleProviderIsCalledOncePerEffectiveRolePlusOneDirectLookup(): void
    {
        $permissions = new RecordingPerRolePermissions([], []);
        $names = [];
        for ($index = 0; $index < 40; $index++) {
            $names[] = sprintf('role-%02d', $index);
        }
        $manager = new AuthorizationManager(new CountingRoles(...$names), $permissions, AuthorizationTenantMode::SINGLE_TENANT);

        $manager->decide($this->request());

        $this->assertSame(41, $permissions->calls);
    }

    // ---------------------------------------------------------------- HTTP edge

    /** @param array{int, string, string} $expected */
    #[DataProvider('httpOutcomes')]
    public function testEveryEdgeResponseIsUncacheableAndLeaksNothing(string $case, array $expected): void
    {
        [$status, $locationOrChallenge, $headerName] = $expected;
        $factory = new Psr17Factory();
        $manager = new class($case) implements AuthorizationManagerInterface {
            public function __construct(private readonly string $case)
            {
            }
            public function decide(AuthorizationRequest $request): AuthorizationDecision
            {
                return match ($this->case) {
                    'denied' => AuthorizationDecision::denied('tenant_membership_denied'),
                    'unavailable' => AuthorizationDecision::unavailable('authorization_provider_failure'),
                    default => AuthorizationDecision::granted(),
                };
            }
            public function allows(AuthorizationRequest $request): bool
            {
                return $this->decide($request)->isGranted();
            }
        };
        $responder = $case === 'basic'
            ? new WwwAuthenticateResponder($factory, $factory, 'Basic realm="api"')
            : new SessionLoginRedirectResponder($factory, '/login');
        $middleware = new AuthorizationMiddleware(
            $manager,
            new AuthenticationAuthorizationRequestResolver(),
            new PermissionName('documents.read'),
            $factory,
            $factory,
            $responder,
        );
        $request = in_array($case, ['redirect', 'basic'], true)
            ? new ServerRequest('GET', '/documents')
            : (new ServerRequest('GET', '/documents'))->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, new AuthenticatedIdentity('user', 'alice', 'app', 'v1'));

        $response = $middleware->process($request, new RecordingHandler($factory));

        $this->assertSame($status, $response->getStatusCode());
        $this->assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        $this->assertSame($locationOrChallenge, $headerName === '' ? '' : $response->getHeaderLine($headerName));
        foreach (['tenant_membership_denied', 'authorization_provider_failure', 'alice'] as $secret) {
            $this->assertStringNotContainsString($secret, (string) $response->getBody());
        }
        if ($status !== 401) {
            $this->assertSame('', $response->getHeaderLine('WWW-Authenticate'));
        }
        if ($status === 403 || $status === 503) {
            $this->assertSame('', $response->getHeaderLine('Location'));
        }
    }

    /** @return iterable<string, array{string, array{int, string, string}}> */
    public static function httpOutcomes(): iterable
    {
        yield 'session login redirect' => ['redirect', [302, '/login', 'Location']];
        yield 'http auth challenge' => ['basic', [401, 'Basic realm="api"', 'WWW-Authenticate']];
        yield 'denied' => ['denied', [403, '', '']];
        yield 'unavailable' => ['unavailable', [503, '', '']];
    }

    #[DataProvider('hostileLoginPaths')]
    public function testLoginRedirectRefusesEveryNonLocalOrInjectableTarget(string $path): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new SessionLoginRedirectResponder(new Psr17Factory(), $path);
    }

    /** @return iterable<string, array{string}> */
    public static function hostileLoginPaths(): iterable
    {
        yield 'empty' => [''];
        yield 'relative' => ['login'];
        yield 'absolute url' => ['https://evil.example/login'];
        yield 'scheme relative' => ['//evil.example'];
        yield 'backslash host' => ['/\\evil.example'];
        yield 'javascript scheme' => ['javascript:alert(1)'];
        yield 'header injection' => ["/login\r\nSet-Cookie: a=b"];
        yield 'nul byte' => ["/login\0"];
        yield 'tab' => ["/log\tin"];
    }

    public function testHandlerReceivesTheAuthorizedInstanceAndLaterMutationOfItsSubjectIsNotReauthorized(): void
    {
        $factory = new Psr17Factory();
        $subject = new \stdClass();
        $subject->status = 'draft';
        $resource = new AuthorizationResource('document', '9', subject: $subject);
        $resolver = new class($resource) implements \GouveaTech\Authorization\Contract\AuthorizationRequestResolverInterface {
            public function __construct(private readonly AuthorizationResource $resource)
            {
            }
            public function resolve(ServerRequestInterface $request, PermissionName $permission): AuthorizationRequest
            {
                return new AuthorizationRequest(
                    new AuthorizationPrincipal('user', 'alice', 'app', 'v1'),
                    $permission,
                    new AuthorizationContext(),
                    $this->resource,
                );
            }
        };
        $manager = new AuthorizationManager(new CountingRoles(), $this->grantingPermissions(), AuthorizationTenantMode::SINGLE_TENANT);
        $middleware = new AuthorizationMiddleware($manager, $resolver, new PermissionName('documents.read'), $factory, $factory, new SessionLoginRedirectResponder($factory, '/login'));
        $captured = new class($factory) implements RequestHandlerInterface {
            public ?AuthorizationResource $resource = null;
            public function __construct(private readonly Psr17Factory $factory)
            {
            }
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $attribute = $request->getAttribute(AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE);
                $this->resource = $attribute instanceof AuthorizationResource ? $attribute : null;
                return $this->factory->createResponse(204);
            }
        };

        $middleware->process(new ServerRequest('GET', '/documents/9'), $captured);
        $this->assertSame($resource, $captured->resource);

        // Characterized limit: the object graph behind the resource is the application's, not frozen here.
        $subject->status = 'published';
        $this->assertSame($subject, $captured->resource->subject);
        $this->assertSame('published', $subject->status);

        $this->expectException(\Error::class);
        /** @phpstan-ignore-next-line assignment to a readonly property is the behaviour under test */
        $resource->identifier = '10';
    }

    public function testSecondMiddlewareInTheChainReplacesTheFirstAuthorizedResource(): void
    {
        $factory = new Psr17Factory();
        $manager = new AuthorizationManager(new CountingRoles(), $this->grantingPermissions(), AuthorizationTenantMode::SINGLE_TENANT);
        $make = function (string $id) use ($manager, $factory): AuthorizationMiddleware {
            $resolver = new class($id) implements \GouveaTech\Authorization\Contract\AuthorizationRequestResolverInterface {
                public function __construct(private readonly string $id)
                {
                }
                public function resolve(ServerRequestInterface $request, PermissionName $permission): AuthorizationRequest
                {
                    return new AuthorizationRequest(
                        new AuthorizationPrincipal('user', 'alice', 'app', 'v1'),
                        $permission,
                        new AuthorizationContext(),
                        new AuthorizationResource('document', $this->id),
                    );
                }
            };
            return new AuthorizationMiddleware($manager, $resolver, new PermissionName('documents.read'), $factory, $factory, new SessionLoginRedirectResponder($factory, '/login'));
        };
        $inner = $make('inner');
        $outer = $make('outer');
        $final = new class($factory) implements RequestHandlerInterface {
            public ?string $seen = null;
            public function __construct(private readonly Psr17Factory $factory)
            {
            }
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $resource = $request->getAttribute(AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE);
                $this->seen = $resource instanceof AuthorizationResource ? $resource->identifier : null;
                return $this->factory->createResponse(204);
            }
        };
        $afterOuter = new class($inner, $final) implements RequestHandlerInterface {
            public function __construct(private readonly AuthorizationMiddleware $inner, private readonly RequestHandlerInterface $final)
            {
            }
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->inner->process($request, $this->final);
            }
        };

        $outer->process(new ServerRequest('GET', '/documents'), $afterOuter);

        $this->assertSame('inner', $final->seen);
    }

    public function testUpstreamAuthenticationRejectionEndsTheChainBeforeAuthorizationRuns(): void
    {
        $factory = new Psr17Factory();
        $service = $this->createStub(AuthenticationServiceInterface::class);
        $contextResolver = new class implements AuthenticationContextResolverInterface {
            public function resolveContext(ServerRequestInterface $request): string
            {
                return 'app';
            }
        };
        $authentication = new AuthenticationMiddleware(
            (new Container())->instance(AuthenticationServiceInterface::class, $service),
            $factory,
            $factory,
            new SessionConfiguration(),
            $contextResolver,
        );
        $calls = new Counter();
        $manager = new class($calls) implements AuthorizationManagerInterface {
            public function __construct(private readonly Counter $calls)
            {
            }
            public function decide(AuthorizationRequest $request): AuthorizationDecision
            {
                $this->calls->count++;
                return AuthorizationDecision::granted();
            }
            public function allows(AuthorizationRequest $request): bool
            {
                return $this->decide($request)->isGranted();
            }
        };
        $authorization = new AuthorizationMiddleware($manager, new AuthenticationAuthorizationRequestResolver(), new PermissionName('documents.read'), $factory, $factory, new SessionLoginRedirectResponder($factory, '/login'));
        $terminal = new class($authorization, $factory) implements RequestHandlerInterface {
            public function __construct(private readonly AuthorizationMiddleware $middleware, private readonly Psr17Factory $factory)
            {
            }
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->middleware->process($request, new RecordingHandler($this->factory));
            }
        };
        $session = $this->createStub(SessionManagerInterface::class);

        $response = $authentication->process(
            (new ServerRequest('GET', '/documents'))->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, $session),
            $terminal,
        );

        // The response here belongs to the upstream Authentication package; Authorization is never reached.
        $this->assertSame(303, $response->getStatusCode());
        $this->assertSame('/login', $response->getHeaderLine('Location'));
        $this->assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        $this->assertSame('', $response->getHeaderLine('WWW-Authenticate'));
        $this->assertSame(0, $calls->count);
    }

    // ---------------------------------------------------------------- helpers

    /** @param list<\GouveaTech\Authorization\Contract\AuthorizationPolicyInterface> $policies */
    private function strict(
        TenantMembershipProviderInterface $membership,
        PermissionAssignmentProviderInterface $permissions,
        ?RoleAssignmentProviderInterface $roles = null,
        array $policies = [],
        ?CrossTenantAuthorizationInterface $crossTenant = null,
    ): AuthorizationManager {
        return new AuthorizationManager(
            $roles ?? new CountingRoles(),
            $permissions,
            AuthorizationTenantMode::STRICT_MULTITENANT,
            $membership,
            $policies,
            crossTenantAuthorization: $crossTenant,
        );
    }

    private function grantingPermissions(?Counter $calls = null): PermissionAssignmentProviderInterface
    {
        return new class($calls) implements PermissionAssignmentProviderInterface {
            public function __construct(private readonly ?Counter $calls)
            {
            }
            public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                if ($this->calls !== null) {
                    $this->calls->count++;
                }
                return [AuthorizationVote::GRANT];
            }
            public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
            {
                return [];
            }
        };
    }

    private function tenant(int $id): TenantReference
    {
        return new TenantReference('integer', (string) $id);
    }

    private function request(
        ?AuthorizationPrincipal $principal = null,
        ?AuthorizationContext $context = null,
        ?AuthorizationResource $resource = null,
    ): AuthorizationRequest {
        return new AuthorizationRequest(
            $principal ?? new AuthorizationPrincipal('user', 'alice', 'app', 'v1'),
            new PermissionName('documents.read'),
            $context ?? new AuthorizationContext(),
            $resource,
        );
    }

    private function decideWith(PermissionAssignmentProviderInterface $permissions): AuthorizationDecision
    {
        return (new AuthorizationManager(new CountingRoles('editor'), $permissions, AuthorizationTenantMode::SINGLE_TENANT))
            ->decide($this->request());
    }
}

final class DecisionBox
{
    public ?AuthorizationDecision $decision = null;
}

final class RecordingMembership implements TenantMembershipProviderInterface
{
    /** @var list<string> */
    public array $askedTenants = [];

    /** @param list<string> $members entries shaped "subject:identifier:context@type:value" */
    public function __construct(private readonly array $members)
    {
    }

    public function belongsTo(AuthorizationPrincipal $principal, TenantReference $tenant): bool
    {
        $this->askedTenants[] = $tenant->type . ':' . $tenant->value;

        return in_array(
            sprintf('%s:%s:%s@%s:%s', $principal->subject, $principal->identifier, $principal->context, $tenant->type, $tenant->value),
            $this->members,
            true,
        );
    }
}

final class SuspendingMembership implements TenantMembershipProviderInterface
{
    /** @param list<string> $members */
    public function __construct(private readonly array $members)
    {
    }

    public function belongsTo(AuthorizationPrincipal $principal, TenantReference $tenant): bool
    {
        Fiber::suspend();

        return in_array(
            sprintf('%s:%s:%s@%s:%s', $principal->subject, $principal->identifier, $principal->context, $tenant->type, $tenant->value),
            $this->members,
            true,
        );
    }
}

final class CountingRoles implements RoleAssignmentProviderInterface
{
    public int $lookups = 0;

    /** @var list<string> */
    private array $names;

    public function __construct(string ...$names)
    {
        $this->names = array_values($names);
    }

    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        $this->lookups++;
        foreach ($this->names as $name) {
            yield new RoleName($name);
        }
    }
}

final class RecordingPerRolePermissions implements PermissionAssignmentProviderInterface
{
    public int $calls = 0;

    /**
     * @param list<AuthorizationVote> $direct
     * @param array<string, list<AuthorizationVote>> $byRole
     */
    public function __construct(private readonly array $direct, private readonly array $byRole)
    {
    }

    public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
    {
        $this->calls++;
        return $this->direct;
    }

    public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
    {
        $this->calls++;
        return $this->byRole[$role->value] ?? [];
    }
}

final class RecordingBatchPermissions implements PermissionAssignmentProviderInterface, BatchPermissionAssignmentProviderInterface
{
    public int $directCalls = 0;
    public int $batchCalls = 0;
    public int $perRoleCalls = 0;

    /** @var list<list<string>> */
    public array $receivedRoles = [];

    /**
     * @param list<AuthorizationVote> $direct
     * @param list<AuthorizationVote> $batch
     * @param array<mixed>|null $override raw answer returned instead of the covered map built from $batch
     */
    public function __construct(
        private readonly array $direct = [],
        private readonly array $batch = [],
        private readonly ?array $override = null,
    ) {
    }

    public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
    {
        $this->directCalls++;
        return $this->direct;
    }

    public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
    {
        $this->perRoleCalls++;
        return [];
    }

    public function roleVotesForRoles(array $roles, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): array
    {
        $this->batchCalls++;
        $names = array_map(static fn (RoleName $role): string => $role->value, $roles);
        $this->receivedRoles[] = $names;

        if ($this->override !== null) {
            /** @var array<string, iterable<AuthorizationVote>> $raw deliberately malformed by some data sets */
            $raw = $this->override;

            return $raw;
        }

        $carrier = in_array('second', $names, true) ? 'second' : ($names[0] ?? '');
        $answer = [];
        foreach ($names as $name) {
            $answer[$name] = $name === $carrier ? $this->batch : [];
        }

        return $answer;
    }
}
