<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Authorization;

/**
 * Mutable accumulator for exactly one decision; created inside AuthorizationManager::evaluate() and discarded
 * with it, so it never outlives or crosses a decision.
 *
 * @internal
 */
final class VoteTally
{
    public int $count = 0;

    public bool $granted = false;

    public bool $denied = false;
}
