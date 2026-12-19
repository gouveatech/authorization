<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Http;

use GouveaTech\Authorization\Contract\AuthenticationFailureResponderInterface;
use InvalidArgumentException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/** Sends browser clients to a configured local login route; it does not invent an HTTP auth challenge. */
final class SessionLoginRedirectResponder implements AuthenticationFailureResponderInterface
{
    public function __construct(
        private readonly ResponseFactoryInterface $responseFactory,
        private readonly string $loginPath,
    ) {
        if (!str_starts_with($loginPath, '/')
            || str_starts_with($loginPath, '//')
            || str_contains($loginPath, '\\')
            || preg_match('/[\x00-\x1f\x7f]/', $loginPath) === 1
        ) {
            throw new InvalidArgumentException('The session login path must be a local path.');
        }
    }

    public function respond(ServerRequestInterface $request): ResponseInterface
    {
        return $this->responseFactory->createResponse(302)
            ->withHeader('Location', $this->loginPath)
            ->withHeader('Cache-Control', 'no-store');
    }
}
