<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Http;

use GouveaTech\Authorization\Contract\AuthenticationFailureResponderInterface;
use InvalidArgumentException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;

/** Emits 401 only with the challenge configured for the application's actual HTTP authentication scheme. */
final class WwwAuthenticateResponder implements AuthenticationFailureResponderInterface
{
    public function __construct(
        private readonly ResponseFactoryInterface $responseFactory,
        private readonly StreamFactoryInterface $streamFactory,
        private readonly string $challenge,
    ) {
        if (trim($challenge) === '' || preg_match('/[\x00-\x1f\x7f]/', $challenge) === 1) {
            throw new InvalidArgumentException('The WWW-Authenticate challenge is invalid.');
        }
    }

    public function respond(ServerRequestInterface $request): ResponseInterface
    {
        return $this->responseFactory->createResponse(401)
            ->withHeader('WWW-Authenticate', $this->challenge)
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('Content-Type', 'text/plain; charset=utf-8')
            ->withBody($this->streamFactory->createStream('Authentication is required.'));
    }
}
