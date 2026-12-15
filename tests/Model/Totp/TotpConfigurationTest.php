<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Model\Totp;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\Test;
use Scheb\TwoFactorBundle\Model\Totp\TotpConfiguration;
use Scheb\TwoFactorBundle\Tests\TestCase;

class TotpConfigurationTest extends TestCase
{
    private const string SECRET = 'secret';
    private const string ALGORITHM = TotpConfiguration::ALGORITHM_SHA1;
    private const int PERIOD = 20;
    private const int DIGITS = 8;

    #[Test]
    public function construct_fullyConfigured_returnValues(): void
    {
        $totpConfig = new TotpConfiguration(self::SECRET, self::ALGORITHM, self::PERIOD, self::DIGITS);
        $this->assertEquals(self::SECRET, $totpConfig->getSecret());
        $this->assertEquals(self::ALGORITHM, $totpConfig->getAlgorithm());
        $this->assertEquals(self::PERIOD, $totpConfig->getPeriod());
        $this->assertEquals(self::DIGITS, $totpConfig->getDigits());
    }

    #[Test]
    public function construct_invalidAlgorithm_throwInvalidArgumentException(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new TotpConfiguration(self::SECRET, 'invalidAlgorithm', self::PERIOD, self::DIGITS);
    }

    #[Test]
    public function construct_invalidAlgorithm_secretNotInStackTrace(): void
    {
        $this->assertNotInStackTraceOfException(
            self::SECRET,
            static fn () => new TotpConfiguration(self::SECRET, 'invalidAlgorithm', self::PERIOD, self::DIGITS),
        );
    }
}
