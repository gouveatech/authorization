<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Policy;

use Closure;
use GouveaTech\Authorization\Contract\AuthorizationPolicyInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use InvalidArgumentException;
use UnexpectedValueException;

/** Named, action-level gate backed by a typed callback. */
final class AuthorizationGate implements AuthorizationPolicyInterface
{
    private Closure $callback;

    public function __construct(
        private readonly PermissionName $permission,
        callable $callback,
        private readonly string $gateName = 'application_gate',
    ) {
        if (preg_match('/\A[a-z][a-z0-9_.-]{0,63}\z/D', $gateName) !== 1) {
            throw new InvalidArgumentException('The authorization gate name is invalid.');
        }
        $this->callback = Closure::fromCallable($callback);
    }

    public function name(): string
    {
        return $this->gateName;
    }

    public function supports(AuthorizationRequest $request): bool
    {
        return $this->permission->equals($request->permission);
    }

    public function vote(AuthorizationRequest $request): AuthorizationVote
    {
        $vote = ($this->callback)($request);
        if (!$vote instanceof AuthorizationVote) {
            throw new UnexpectedValueException('The authorization gate returned an invalid vote.');
        }

        return $vote;
    }
}
