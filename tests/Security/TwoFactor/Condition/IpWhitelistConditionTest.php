<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\TwoFactor\Condition;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Scheb\TwoFactorBundle\Security\TwoFactor\Condition\IpWhitelistCondition;
use Scheb\TwoFactorBundle\Security\TwoFactor\IpWhitelist\IpWhitelistProviderInterface;
use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\HttpFoundation\Request;
use function defined;

class IpWhitelistConditionTest extends AbstractAuthenticationContextTestCase
{
    private IpWhitelistCondition $ipWhitelistHandler;

    protected function setUp(): void
    {
        $this->ipWhitelistHandler = $this->createIpWhitelistCondition([
            '127.0.0.1',
            '192.168.0.0/16',
            '2001:0db8:85a3:0000:0000:8a2e:0370:7334',
            '2001:db8:abcd:0012::0/64',
            '2002:c000:0204::/48',
        ]);
    }

    /**
     * @param string[] $ipWhitelist
     */
    private function createIpWhitelistCondition(array $ipWhitelist): IpWhitelistCondition
    {
        $ipWhitelistProvider = $this->createMock(IpWhitelistProviderInterface::class);
        $ipWhitelistProvider
            ->expects($this->any())
            ->method('getWhitelistedIps')
            ->willReturn($ipWhitelist);

        return new IpWhitelistCondition($ipWhitelistProvider);
    }

    private function createRequestWithIp(string $ip): MockObject|Request
    {
        $request = $this->createRequest();
        $request
            ->expects($this->once())
            ->method('getClientIp')
            ->willReturn($ip);

        return $request;
    }

    #[Test]
    #[DataProvider('provideWhitelistedIps')]
    public function shouldPerformTwoFactorAuthentication_ipIsWhitelisted_returnFalse(string $ip): void
    {
        $request = $this->createRequestWithIp($ip);
        $originalToken = $this->createToken();
        $authenticationContext = $this->createAuthenticationContext($request, $originalToken);

        $returnValue = $this->ipWhitelistHandler->shouldPerformTwoFactorAuthentication($authenticationContext);
        $this->assertFalse($returnValue);
    }

    /**
     * @return string[][]
     */
    public static function provideWhitelistedIps(): array
    {
        return [
            ['127.0.0.1'],
            ['192.168.0.1'],
            ['2001:0db8:85a3:0000:0000:8a2e:0370:7334'],
            ['2001:db8:abcd:0012:0000:0000:0000:0001'],
            'IPv4-mapped' => ['::ffff:192.168.0.1'],
            'subnet within 6to4' => ['2002:c000:204::1'],
        ];
    }

    #[Test]
    public function shouldPerformTwoFactorAuthentication_ipNotWhitelisted_returnTrue(): void
    {
        $request = $this->createRequestWithIp('1.1.1.1');
        $transformedToken = $this->createToken();
        $authenticationContext = $this->createAuthenticationContext($request);

        $returnValue = $this->ipWhitelistHandler->shouldPerformTwoFactorAuthentication($authenticationContext);
        $this->assertTrue($returnValue);
    }

    #[Test]
    public function shouldPerformTwoFactorAuthentication_mappedIpNotWhitelisted_returnTrue(): void
    {
        $request = $this->createRequestWithIp('::ffff:1.1.1.1');
        $authenticationContext = $this->createAuthenticationContext($request);

        $returnValue = $this->ipWhitelistHandler->shouldPerformTwoFactorAuthentication($authenticationContext);
        $this->assertTrue($returnValue);
    }

    #[Test]
    #[DataProvider('providePrivateIps')]
    public function shouldPerformTwoFactorAuthentication_privateSubnetsWhitelistedAndPrivateIp_returnFalse(string $ip): void
    {
        $ipWhitelistHandler = $this->createIpWhitelistCondition(IpUtils::PRIVATE_SUBNETS);
        $request = $this->createRequestWithIp($ip);
        $authenticationContext = $this->createAuthenticationContext($request);

        $returnValue = $ipWhitelistHandler->shouldPerformTwoFactorAuthentication($authenticationContext);
        $this->assertFalse($returnValue);
    }

    #[Test]
    #[DataProvider('providePrivateIps')]
    public function shouldPerformTwoFactorAuthentication_privateRangesWhitelistedAndPrivateIp_returnFalse(string $ip): void
    {
        if (!defined(IpUtils::class.'::PRIVATE_RANGES')) {
            $this->markTestSkipped('IpUtils::PRIVATE_RANGES is not available in this Symfony version.');
        }

        $ipWhitelistHandler = $this->createIpWhitelistCondition(IpUtils::PRIVATE_RANGES);
        $request = $this->createRequestWithIp($ip);
        $authenticationContext = $this->createAuthenticationContext($request);

        $returnValue = $ipWhitelistHandler->shouldPerformTwoFactorAuthentication($authenticationContext);
        $this->assertFalse($returnValue);
    }

    /**
     * @return string[][]
     */
    public static function providePrivateIps(): array
    {
        return [
            'IPv4' => ['192.168.0.1'],
            'IPv4-mapped' => ['::ffff:192.168.0.1'],
            'IPv6 loopback' => ['::1'],
            'IPv6 unique local' => ['fd00::1'],
        ];
    }

    #[Test]
    #[DataProvider('providePublicIps')]
    public function shouldPerformTwoFactorAuthentication_privateSubnetsWhitelistedAndPublicIp_returnTrue(string $ip): void
    {
        $ipWhitelistHandler = $this->createIpWhitelistCondition(IpUtils::PRIVATE_SUBNETS);
        $request = $this->createRequestWithIp($ip);
        $authenticationContext = $this->createAuthenticationContext($request);

        $returnValue = $ipWhitelistHandler->shouldPerformTwoFactorAuthentication($authenticationContext);
        $this->assertTrue($returnValue);
    }

    #[Test]
    #[DataProvider('providePublicIps')]
    public function shouldPerformTwoFactorAuthentication_privateRangesWhitelistedAndPublicIp_returnTrue(string $ip): void
    {
        if (!defined(IpUtils::class.'::PRIVATE_RANGES')) {
            $this->markTestSkipped('IpUtils::PRIVATE_RANGES is not available in this Symfony version.');
        }

        $ipWhitelistHandler = $this->createIpWhitelistCondition(IpUtils::PRIVATE_RANGES);
        $request = $this->createRequestWithIp($ip);
        $authenticationContext = $this->createAuthenticationContext($request);

        $returnValue = $ipWhitelistHandler->shouldPerformTwoFactorAuthentication($authenticationContext);
        $this->assertTrue($returnValue);
    }

    /**
     * @return string[][]
     */
    public static function providePublicIps(): array
    {
        return [
            'IPv4' => ['1.1.1.1'],
            'IPv6' => ['2606:4700:4700::1111'],
            'IPv4-mapped' => ['::ffff:1.1.1.1'],
            'IPv4-mapped, hexadecimal' => ['0:0:0:0:0:ffff:101:101'],
            'IPv4-compatible' => ['::1.1.1.1'],
            '6to4' => ['2002:101:101::1'],
            'Teredo' => ['2001:0:4136:e378:8000:63bf:fefe:fefe'],
            'NAT64' => ['64:ff9b::101:101'],
            'NAT64 local-use' => ['64:ff9b:1::101:101'],
        ];
    }
}
