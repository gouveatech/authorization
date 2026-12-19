<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Http;

use GouveaTech\Authorization\Contract\AuthorizationManagerInterface;
use GouveaTech\Authorization\Contract\AuthorizationRequestResolverInterface;
use GouveaTech\Authorization\Contract\AuthenticationFailureResponderInterface;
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
    /** Trusted resource object authorized by this middleware; request input under this key is always replaced. */
    public const AUTHORIZED_RESOURCE_ATTRIBUTE = 'gouveatech.authorization.authorized_resource';

    public function __construct(
        private readonly AuthorizationManagerInterface $manager,
        private readonly AuthorizationRequestResolverInterface $requestResolver,
        private readonly PermissionName $permission,
        private readonly ResponseFactoryInterface $responseFactory,
        private readonly StreamFactoryInterface $streamFactory,
        private readonly AuthenticationFailureResponderInterface $authenticationFailureResponder,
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
            try {
                $response = $this->authenticationFailureResponder->respond($request);
                if ($response->getStatusCode() === 401 && trim($response->getHeaderLine('WWW-Authenticate')) === '') {
                    return $this->errorResponse(503, 'Authentication is temporarily unavailable.');
                }

                return $response;
            } catch (Throwable) {
                return $this->errorResponse(503, 'Authentication is temporarily unavailable.');
            }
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

        $handlerRequest = $authorizationRequest->resource === null
            ? $request->withoutAttribute(self::AUTHORIZED_RESOURCE_ATTRIBUTE)
            : $request->withAttribute(self::AUTHORIZED_RESOURCE_ATTRIBUTE, $authorizationRequest->resource);

        return $handler->handle($handlerRequest);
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
