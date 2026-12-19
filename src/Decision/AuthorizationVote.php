<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Decision;

/** Voters abstain unless they have an opinion; any denial overrides every grant. */
enum AuthorizationVote: string
{
    case GRANT = 'grant';
    case DENY = 'deny';
    case ABSTAIN = 'abstain';
}
