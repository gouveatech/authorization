<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Tests\Context;

use GouveaTech\Authorization\Context\AuthorizationContext;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class AuthorizationContextTest extends TestCase
{
    public function testTrustedScalarAttributesAreAvailable(): void
    {
        $context = new AuthorizationContext(null, 'request-42', [
            'feature_enabled' => true,
            'quota' => 3,
            'source' => 'router',
        ]);

        $this->assertTrue($context->attribute('feature_enabled'));
        $this->assertSame(3, $context->attribute('quota'));
        $this->assertSame('router', $context->attribute('source'));
    }

    public function testUnsafeAttributeNamesAreRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new AuthorizationContext(attributes: ['Tenant' => 'tenant-a']);
    }

    public function testNonscalarAttributesAreRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new AuthorizationContext(attributes: ['feature_enabled' => ['yes']]);
    }

    public function testControlCharactersInCorrelationIdAreRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new AuthorizationContext(correlationId: "request\n42");
    }
}
