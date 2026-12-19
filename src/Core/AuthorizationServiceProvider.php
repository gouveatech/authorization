<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Core;

use GouveaTech\Authorization\Contract\AuthorizationManagerInterface;
use GouveaTech\Core\Application\Application;
use GouveaTech\Core\Config\ConfigRepository;
use GouveaTech\Core\Container\Container;
use GouveaTech\Core\Provider\ServiceProvider;

/** Optional Core bridge. The manager is immutable; request data is never stored in the container. */
final class AuthorizationServiceProvider implements ServiceProvider
{
    public function __construct(private readonly AuthorizationManagerInterface $manager)
    {
    }

    public function id(): string
    {
        return 'gouveatech.authorization';
    }

    public function dependencies(): array
    {
        return [];
    }

    public function register(Container $container, ConfigRepository $configuration): void
    {
        $container->instance(AuthorizationManagerInterface::class, $this->manager);
    }

    public function boot(Application $application): void
    {
    }

    public function shutdown(Application $application): void
    {
    }
}
