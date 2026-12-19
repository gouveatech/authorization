<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Tests\Core;

use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Authorization\AuthorizationTenantMode;
use GouveaTech\Authorization\Contract\AuthorizationManagerInterface;
use GouveaTech\Authorization\Core\AuthorizationServiceProvider;
use GouveaTech\Authorization\Provider\DenyAllPermissionAssignmentProvider;
use GouveaTech\Authorization\Provider\DenyAllRoleAssignmentProvider;
use GouveaTech\Core\Config\ConfigRepository;
use GouveaTech\Core\Container\Container;
use PHPUnit\Framework\TestCase;

final class AuthorizationServiceProviderTest extends TestCase
{
    public function testCoreProviderRegistersTheStatelessManager(): void
    {
        $manager = new AuthorizationManager(
            new DenyAllRoleAssignmentProvider(),
            new DenyAllPermissionAssignmentProvider(),
            AuthorizationTenantMode::SINGLE_TENANT,
        );
        $container = new Container();
        $provider = new AuthorizationServiceProvider($manager);
        $provider->register($container, new ConfigRepository([]));

        $this->assertSame('gouveatech.authorization', $provider->id());
        $this->assertSame($manager, $container->get(AuthorizationManagerInterface::class));
        $this->assertSame([], $provider->dependencies());
    }
}
