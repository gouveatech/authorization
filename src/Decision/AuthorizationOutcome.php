<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Decision;

enum AuthorizationOutcome: string
{
    case GRANTED = 'granted';
    case DENIED = 'denied';
    case UNAVAILABLE = 'unavailable';
}
