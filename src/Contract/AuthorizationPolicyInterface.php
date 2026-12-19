<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Request\AuthorizationRequest;

/** A stateless rule for an action, resource, identity, or trusted context. */
interface AuthorizationPolicyInterface
{
    public function name(): string;

    public function supports(AuthorizationRequest $request): bool;

    public function vote(AuthorizationRequest $request): AuthorizationVote;
}
