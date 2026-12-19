<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Authorization;

use GouveaTech\Authorization\Audit\AuthorizationAuditEvent;
use GouveaTech\Authorization\Contract\AuthorizationAuditHookInterface;
use GouveaTech\Authorization\Contract\AuthorizationManagerInterface;
use GouveaTech\Authorization\Contract\AuthorizationPolicyInterface;
use GouveaTech\Authorization\Contract\CrossTenantAuthorizationInterface;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationDecision;
use GouveaTech\Authorization\Decision\AuthorizationOutcome;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Policy\TenantBoundaryPolicy;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Role\RoleHierarchy;
use Throwable;
use UnexpectedValueException;

/** Stateless decision coordinator. Every identity, resource and context arrives as an explicit argument. */
final class AuthorizationManager implements AuthorizationManagerInterface
{
    /** Upper bound on votes read from one provider call; a faulty or hostile stream becomes UNAVAILABLE. */
    private const MAX_VOTES_PER_SOURCE = 1024;

    /** @var list<AuthorizationPolicyInterface> */
    private array $policies;

    private RoleHierarchy $roleHierarchy;

    private TenantBoundaryPolicy $tenantBoundary;

    /** @param array<array-key, mixed> $policies */
    public function __construct(
        private readonly RoleAssignmentProviderInterface $roleAssignments,
        private readonly PermissionAssignmentProviderInterface $permissionAssignments,
        array $policies = [],
        ?RoleHierarchy $roleHierarchy = null,
        ?CrossTenantAuthorizationInterface $crossTenantAuthorization = null,
        private readonly ?AuthorizationAuditHookInterface $auditHook = null,
    ) {
        $validatedPolicies = [];
        foreach ($policies as $policy) {
            if (!$policy instanceof AuthorizationPolicyInterface) {
                throw new UnexpectedValueException('Every authorization policy must implement AuthorizationPolicyInterface.');
            }
            $validatedPolicies[] = $policy;
        }

        $this->policies = $validatedPolicies;
        $this->roleHierarchy = $roleHierarchy ?? new RoleHierarchy();
        $this->tenantBoundary = new TenantBoundaryPolicy($crossTenantAuthorization);
    }

    public function decide(AuthorizationRequest $request): AuthorizationDecision
    {
        $ruleNames = [];
        $failureType = null;
        try {
            $decision = $this->evaluate($request, $ruleNames);
        } catch (Throwable $failure) {
            $decision = AuthorizationDecision::unavailable('authorization_provider_failure');
            $failureType = $failure::class;
        }

        if ($this->auditHook !== null) {
            try {
                $this->auditHook->record(new AuthorizationAuditEvent(
                    $request->permission,
                    $decision->outcome,
                    $decision->reasonCode,
                    $request->resource?->type,
                    array_values(array_unique($ruleNames)),
                    $failureType,
                ));
            } catch (Throwable) {
                return AuthorizationDecision::unavailable('authorization_audit_failure');
            }
        }

        return $decision;
    }

    public function allows(AuthorizationRequest $request): bool
    {
        return $this->decide($request)->isGranted();
    }

    /** @param list<string> $ruleNames */
    private function evaluate(AuthorizationRequest $request, array &$ruleNames): AuthorizationDecision
    {
        if ($this->tenantBoundary->supports($request)) {
            $ruleNames[] = $this->tenantBoundary->name();
            if ($this->tenantBoundary->vote($request) === AuthorizationVote::DENY) {
                return AuthorizationDecision::denied('tenant_boundary_denied');
            }
        }

        $votes = [];
        $this->collectVotes($this->permissionAssignments->directVotesFor(
            $request->principal,
            $request->permission,
            $request->context,
        ), $votes);

        $roles = $this->roleAssignments->rolesFor($request->principal, $request->context);
        $effectiveRoles = $this->roleHierarchy->effectiveRoles($roles);
        foreach ($effectiveRoles as $role) {
            $this->collectVotes($this->permissionAssignments->roleVotesFor(
                $role,
                $request->principal,
                $request->permission,
                $request->context,
            ), $votes);
        }

        foreach ($this->policies as $policy) {
            if (!$policy->supports($request)) {
                continue;
            }
            $ruleName = $policy->name();
            if (preg_match('/\A[a-z][a-z0-9_.-]{0,63}\z/D', $ruleName) !== 1) {
                throw new UnexpectedValueException('An authorization policy returned an invalid name.');
            }
            $ruleNames[] = $ruleName;
            $votes[] = $this->requireVote($policy->vote($request));
        }

        foreach ($votes as $vote) {
            if ($vote === AuthorizationVote::DENY) {
                return AuthorizationDecision::denied('explicit_denial');
            }
        }
        foreach ($votes as $vote) {
            if ($vote === AuthorizationVote::GRANT) {
                return AuthorizationDecision::granted();
            }
        }

        return AuthorizationDecision::denied('default_deny');
    }

    /**
     * @param iterable<mixed> $source
     * @param list<AuthorizationVote> $votes
     */
    private function collectVotes(iterable $source, array &$votes): void
    {
        $read = 0;
        foreach ($source as $vote) {
            if (++$read > self::MAX_VOTES_PER_SOURCE) {
                throw new UnexpectedValueException('An authorization provider returned too many votes.');
            }
            $votes[] = $this->requireVote($vote);
        }
    }

    private function requireVote(mixed $vote): AuthorizationVote
    {
        if (!$vote instanceof AuthorizationVote) {
            throw new UnexpectedValueException('An authorization provider returned an invalid vote.');
        }

        return $vote;
    }
}
