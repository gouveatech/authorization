<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Http;

use GouveaTech\Authorization\Contract\AuthorizationManagerInterface;
use GouveaTech\Authorization\Contract\AuthorizationRequestResolverInterface;
use GouveaTech\Authorization\Decision\AuthorizationOutcome;
use GouveaTech\Authorization\Permission\PermissionName;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Throwable;

/** PSR-15 route middleware. Only an explicit grant reaches the next handler. */
final class AuthorizationMiddleware implements MiddlewareInterface
{
    public function __construct(
        private readonly AuthorizationManagerInterface $manager,
        private readonly AuthorizationRequestResolverInterface $requestResolver,
        private readonly PermissionName $permission,
        private readonly ResponseFactoryInterface $responseFactory,
        private readonly StreamFactoryInterface $streamFactory,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        try {
            $authorizationRequest = $this->requestResolver->resolve($request, $this->permission);
        } catch (Throwable) {
            return $this->errorResponse(503, 'Authorization is temporarily unavailable.');
        }

        if ($authorizationRequest === null) {
            return $this->errorResponse(401, 'Authentication is required.');
        }

        try {
            $decision = $this->manager->decide($authorizationRequest);
        } catch (Throwable) {
            return $this->errorResponse(503, 'Authorization is temporarily unavailable.');
        }

        if ($decision->outcome === AuthorizationOutcome::UNAVAILABLE) {
            return $this->errorResponse(503, 'Authorization is temporarily unavailable.');
        }
        if (!$decision->isGranted()) {
            return $this->errorResponse(403, 'Access denied.');
        }

        return $handler->handle($request);
    }

    private function errorResponse(int $status, string $message): ResponseInterface
    {
        $body = $this->streamFactory->createStream($message);
        return $this->responseFactory->createResponse($status)
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('Content-Type', 'text/plain; charset=utf-8')
            ->withBody($body);
    }
}
