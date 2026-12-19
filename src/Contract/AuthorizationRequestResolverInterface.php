<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use Psr\Http\Message\ServerRequestInterface;

/** Returns null when the request has no authenticated identity. */
interface AuthorizationRequestResolverInterface
{
    public function resolve(ServerRequestInterface $request, PermissionName $permission): ?AuthorizationRequest;
}
