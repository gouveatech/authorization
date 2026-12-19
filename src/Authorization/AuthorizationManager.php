<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Authorization;

use GouveaTech\Authorization\Audit\AuthorizationAuditEvent;
use GouveaTech\Authorization\Contract\AuthorizationAuditHookInterface;
use GouveaTech\Authorization\Contract\AuthorizationManagerInterface;
use GouveaTech\Authorization\Contract\AuthorizationPolicyInterface;
use GouveaTech\Authorization\Contract\BatchPermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\CrossTenantAuthorizationInterface;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\TenantMembershipProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationDecision;
use GouveaTech\Authorization\Decision\AuthorizationOutcome;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Policy\TenantBoundaryPolicy;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Role\RoleHierarchy;
use InvalidArgumentException;
use Throwable;
use UnexpectedValueException;

/** Stateless decision coordinator. Every identity, resource and context arrives as an explicit argument. */
final class AuthorizationManager implements AuthorizationManagerInterface
{
    /** Upper bound on all provider and policy votes consumed in one decision. */
    private const MAX_VOTES_PER_DECISION = 1024;

    /** @var list<AuthorizationPolicyInterface> */
    private array $policies;

    private RoleHierarchy $roleHierarchy;

    private TenantBoundaryPolicy $tenantBoundary;

    /** @param array<array-key, mixed> $policies */
    public function __construct(
        private readonly RoleAssignmentProviderInterface $roleAssignments,
        private readonly PermissionAssignmentProviderInterface $permissionAssignments,
        private readonly AuthorizationTenantMode $tenantMode,
        private readonly ?TenantMembershipProviderInterface $tenantMembershipProvider = null,
        array $policies = [],
        ?RoleHierarchy $roleHierarchy = null,
        ?CrossTenantAuthorizationInterface $crossTenantAuthorization = null,
        private readonly ?AuthorizationAuditHookInterface $auditHook = null,
    ) {
        if ($tenantMode === AuthorizationTenantMode::STRICT_MULTITENANT && $tenantMembershipProvider === null) {
            throw new InvalidArgumentException('Strict multitenant mode requires a tenant membership provider.');
        }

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
        if ($this->tenantMode === AuthorizationTenantMode::STRICT_MULTITENANT) {
            $ruleNames[] = 'tenant_membership';
            $tenant = $request->context->tenant;
            if ($tenant === null) {
                return AuthorizationDecision::denied('tenant_context_required');
            }

            $membershipProvider = $this->tenantMembershipProvider;
            if ($membershipProvider === null) {
                throw new InvalidArgumentException('Strict multitenant mode requires a tenant membership provider.');
            }
            if (!$membershipProvider->belongsTo($request->principal, $tenant)) {
                return AuthorizationDecision::denied('tenant_membership_denied');
            }
        }

        if ($this->tenantBoundary->supports($request)) {
            $ruleNames[] = $this->tenantBoundary->name();
            if ($this->tenantBoundary->vote($request) === AuthorizationVote::DENY) {
                return AuthorizationDecision::denied('tenant_boundary_denied');
            }
        }

        $votes = [];
        $voteCount = 0;
        $this->collectVotes($this->permissionAssignments->directVotesFor(
            $request->principal,
            $request->permission,
            $request->context,
        ), $votes, $voteCount);

        $roles = $this->roleAssignments->rolesFor($request->principal, $request->context);
        $effectiveRoles = $this->roleHierarchy->effectiveRoles($roles);
        if ($effectiveRoles !== []) {
            if ($this->permissionAssignments instanceof BatchPermissionAssignmentProviderInterface) {
                $this->collectVotes($this->permissionAssignments->roleVotesForRoles(
                    $effectiveRoles,
                    $request->principal,
                    $request->permission,
                    $request->context,
                ), $votes, $voteCount);
            } else {
                foreach ($effectiveRoles as $role) {
                    $this->collectVotes($this->permissionAssignments->roleVotesFor(
                        $role,
                        $request->principal,
                        $request->permission,
                        $request->context,
                    ), $votes, $voteCount);
                }
            }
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
            $this->appendVote($policy->vote($request), $votes, $voteCount);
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
    private function collectVotes(iterable $source, array &$votes, int &$voteCount): void
    {
        foreach ($source as $vote) {
            $this->appendVote($vote, $votes, $voteCount);
        }
    }

    /** @param list<AuthorizationVote> $votes */
    private function appendVote(mixed $vote, array &$votes, int &$voteCount): void
    {
        if (++$voteCount > self::MAX_VOTES_PER_DECISION) {
            throw new UnexpectedValueException('Authorization sources returned too many votes.');
        }
        $votes[] = $this->requireVote($vote);
    }

    private function requireVote(mixed $vote): AuthorizationVote
    {
        if (!$vote instanceof AuthorizationVote) {
            throw new UnexpectedValueException('An authorization provider returned an invalid vote.');
        }

        return $vote;
    }
}
