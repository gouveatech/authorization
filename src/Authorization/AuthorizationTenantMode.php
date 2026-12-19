<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Authorization;

/** The tenant security model must be chosen when constructing an authorization manager. */
enum AuthorizationTenantMode: string
{
    case SINGLE_TENANT = 'single_tenant';
    case STRICT_MULTITENANT = 'strict_multitenant';
}
