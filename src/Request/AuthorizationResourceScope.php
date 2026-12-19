<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Request;

/** Explicitly distinguishes tenant-owned resources from intentionally global resources. */
enum AuthorizationResourceScope: string
{
    case TENANT_SCOPED = 'tenant_scoped';
    case GLOBAL = 'global';
}
