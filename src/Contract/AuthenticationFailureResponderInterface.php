<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Contract;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/** Responds when the authorization resolver has no trusted authenticated identity.
 * A response with status 401 must include WWW-Authenticate; the middleware replaces a malformed 401 with 503.
 */
interface AuthenticationFailureResponderInterface
{
    public function respond(ServerRequestInterface $request): ResponseInterface;
}
