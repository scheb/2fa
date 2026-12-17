<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\TwoFactor;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Scheb\TwoFactorBundle\DependencyInjection\Factory\Security\TwoFactorFactory;
use Scheb\TwoFactorBundle\Security\Http\Utils\RequestDataReader;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorFirewallConfig;
use Scheb\TwoFactorBundle\Tests\TestCase;
use Symfony\Component\HttpFoundation\HeaderBag;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Http\HttpUtils;

class TwoFactorFirewallConfigTest extends TestCase
{
    private const FIREWALL_NAME = 'firewallName';
    private const FULL_OPTIONS = [
        'check_path' => 'check_path_route_name',
        'post_only' => false,
        'auth_form_path' => 'auth_form_path_route_name',
        'multi_factor' => true,
        'auth_code_parameter_name' => 'auth_code_param',
        'trusted_parameter_name' => 'trusted_param',
        'remember_me_sets_trusted' => true,
        'enable_csrf' => true,
        'csrf_parameter' => 'parameter_name',
        'csrf_token_id' => 'token_id',
        'csrf_header' => 'header_name',
    ];

    private MockObject|HttpUtils $httpUtils;
    private MockObject|RequestDataReader $requestDataReader;

    protected function setUp(): void
    {
        $this->httpUtils = $this->createMock(HttpUtils::class);
        $this->requestDataReader = $this->createMock(RequestDataReader::class);
    }

    /**
     * @param array<string,mixed> $options
     */
    private function createConfig(array $options = self::FULL_OPTIONS): TwoFactorFirewallConfig
    {
        return new TwoFactorFirewallConfig(
            $options,
            self::FIREWALL_NAME,
            $this->httpUtils,
            $this->requestDataReader,
        );
    }

    private function stubRequestMethod(MockObject|Request $request, string $method): void
    {
        $request
            ->expects($this->any())
            ->method('isMethod')
            ->willReturnCallback(static fn (string $arg) => $arg === $method);
    }

    private function stubCheckRequestPath(MockObject|Request $request, string $pathToCheck, bool $result): void
    {
        $this->httpUtils
            ->expects($this->any())
            ->method('checkRequestPath')
            ->with($request, $pathToCheck)
            ->willReturn($result);
    }

    #[Test]
    public function getFirewallName_isSet_returnFirewallName(): void
    {
        $this->assertEquals(self::FIREWALL_NAME, $this->createConfig()->getFirewallName());
    }

    #[Test]
    public function isMultiFactor_optionSet_returnThatValue(): void
    {
        $returnValue = $this->createConfig()->isMultiFactor();
        $this->assertTrue($returnValue);
    }

    #[Test]
    public function getAuthCodeParameterName_optionSet_returnThatValue(): void
    {
        $returnValue = $this->createConfig()->getAuthCodeParameterName();
        $this->assertEquals('auth_code_param', $returnValue);
    }

    #[Test]
    public function getTrustedParameterName_optionSet_returnThatValue(): void
    {
        $returnValue = $this->createConfig()->getTrustedParameterName();
        $this->assertEquals('trusted_param', $returnValue);
    }

    #[Test]
    public function isRememberMeSetsTrusted_optionIsNotSet_returnFalse(): void
    {
        $returnValue = $this->createConfig([])->isRememberMeSetsTrusted();
        $this->assertFalse($returnValue);
    }

    #[Test]
    public function isRememberMeSetsTrusted_optionDisabled_returnTrue(): void
    {
        $returnValue = $this->createConfig(['remember_me_sets_trusted' => false])->isRememberMeSetsTrusted();
        $this->assertFalse($returnValue);
    }

    #[Test]
    public function isRememberMeSetsTrusted_optionEnabled_returnTrue(): void
    {
        $returnValue = $this->createConfig(self::FULL_OPTIONS)->isRememberMeSetsTrusted();
        $this->assertTrue($returnValue);
    }

    #[Test]
    public function getCsrfParameterName_optionSet_returnThatValue(): void
    {
        $returnValue = $this->createConfig()->getCsrfParameterName();
        $this->assertEquals('parameter_name', $returnValue);
    }

    #[Test]
    public function getCsrfTokenId_optionSet_returnThatValue(): void
    {
        $returnValue = $this->createConfig()->getCsrfTokenId();
        $this->assertEquals('token_id', $returnValue);
    }

    #[Test]
    public function getCsrfHeader_optionSet_returnThatValue(): void
    {
        $returnValue = $this->createConfig()->getCsrfHeader();
        $this->assertEquals('header_name', $returnValue);
    }

    #[Test]
    public function isCsrfProtectionEnabled_csrfOptionIsNotSet_returnFalse(): void
    {
        $returnValue = $this->createConfig([])->isCsrfProtectionEnabled();
        $this->assertFalse($returnValue);
    }

    #[Test]
    public function isCsrfProtectionEnabled_csrfDisabled_returnTrue(): void
    {
        $returnValue = $this->createConfig(['enable_csrf' => false])->isCsrfProtectionEnabled();
        $this->assertFalse($returnValue);
    }

    #[Test]
    public function isCsrfProtectionEnabled_csrfEnabled_returnTrue(): void
    {
        $returnValue = $this->createConfig(self::FULL_OPTIONS)->isCsrfProtectionEnabled();
        $this->assertTrue($returnValue);
    }

    #[Test]
    public function getAuthFormPath_optionSet_returnThatValue(): void
    {
        $returnValue = $this->createConfig()->getAuthFormPath();
        $this->assertEquals('auth_form_path_route_name', $returnValue);
    }

    #[Test]
    public function getAuthFormPath_optionNotSet_returnDefault(): void
    {
        $returnValue = $this->createConfig([])->getAuthFormPath();
        $this->assertEquals('/2fa', $returnValue);
    }

    #[Test]
    public function getCheckPath_optionSet_returnThatValue(): void
    {
        $returnValue = $this->createConfig()->getCheckPath();
        $this->assertEquals('check_path_route_name', $returnValue);
    }

    #[Test]
    public function getCheckPath_optionNotSet_returnDefault(): void
    {
        $returnValue = $this->createConfig([])->getCheckPath();
        $this->assertEquals('/2fa_check', $returnValue);
    }

    #[Test]
    public function isPostOnly_optionSet_returnThatValue(): void
    {
        $returnValue = $this->createConfig()->isPostOnly();
        $this->assertFalse($returnValue);
    }

    #[Test]
    public function isPostOnly_optionNotSet_returnDefault(): void
    {
        $returnValue = $this->createConfig([])->isPostOnly();
        $this->assertTrue($returnValue);
    }

    #[Test]
    public function isCheckPathRequest_pathNotMatches_returnFalse(): void
    {
        $request = $this->createMock(Request::class);
        $this->stubRequestMethod($request, 'POST');
        $this->stubcheckRequestPath($request, '/check_path', false);

        $config = $this->createConfig([
            'check_path' => '/check_path',
            'post_only' => true,
        ]);
        $this->assertFalse($config->isCheckPathRequest($request));
    }

    #[Test]
    public function isCheckPathRequest_pathMatchesButWrongMethod_returnFalse(): void
    {
        $request = $this->createMock(Request::class);
        $this->stubRequestMethod($request, 'GET');
        $this->stubcheckRequestPath($request, '/check_path', true);

        $config = $this->createConfig([
            'check_path' => '/check_path',
            'post_only' => true,
        ]);
        $this->assertFalse($config->isCheckPathRequest($request));
    }

    #[Test]
    public function isCheckPathRequest_pathMatchesAndCorrectMethod_returnTrue(): void
    {
        $request = $this->createMock(Request::class);
        $this->stubRequestMethod($request, 'POST');
        $this->stubcheckRequestPath($request, '/check_path', true);

        $config = $this->createConfig([
            'check_path' => '/check_path',
            'post_only' => true,
        ]);

        $this->assertTrue($config->isCheckPathRequest($request));
    }

    #[Test]
    public function isAuthFormRequest_pathMatches_returnTrue(): void
    {
        $request = $this->createMock(Request::class);
        $this->stubcheckRequestPath($request, '/auth_form_path', true);
        $config = $this->createConfig(['auth_form_path' => '/auth_form_path']);

        $this->assertTrue($config->isAuthFormRequest($request));
    }

    #[Test]
    public function isAuthFormRequest_differentPath_returnFalse(): void
    {
        $request = $this->createMock(Request::class);
        $this->stubcheckRequestPath($request, '/auth_form_path', false);
        $config = $this->createConfig(['auth_form_path' => '/auth_form_path']);

        $this->assertFalse($config->isAuthFormRequest($request));
    }

    #[Test]
    public function getAuthCodeFromRequest_parameterConfigured_returnRequestData(): void
    {
        $request = $this->createMock(Request::class);
        $config = $this->createConfig(['auth_code_parameter_name' => 'auth_code']);

        $this->requestDataReader
            ->expects($this->once())
            ->method('getRequestValue')
            ->with($this->identicalTo($request), 'auth_code')
            ->willReturn('authCodeValue');

        $returnValue = $config->getAuthCodeFromRequest($request);
        $this->assertEquals('authCodeValue', $returnValue);
    }

    #[Test]
    #[DataProvider('provideTrueLikeValues')]
    public function hasTrustedDeviceParameterInRequest_trueLikeValue_returnTrue(string|int|float|bool $value): void
    {
        $request = $this->createMock(Request::class);
        $config = $this->createConfig(['trusted_parameter_name' => 'trusted_flag']);

        $this->requestDataReader
            ->expects($this->once())
            ->method('getRequestValue')
            ->with($this->identicalTo($request), 'trusted_flag')
            ->willReturn($value);

        $returnValue = $config->hasTrustedDeviceParameterInRequest($request);
        $this->assertTrue($returnValue);
    }

    /**
     * @return array<array<string|int|float|bool>>
     */
    public static function provideTrueLikeValues(): array
    {
        return [
            [true],
            [1],
            [1.0],
            ['1'],
            ['true'],
            ['TRUE'],
            ['on'],
            ['yes'],
            ['trusted'], // Custom value of a checkbox
        ];
    }

    #[Test]
    #[DataProvider('provideFalseLikeValues')]
    public function hasTrustedDeviceParameterInRequest_falseLikeValue_returnFalse(string|int|float|bool|null $value): void
    {
        $request = $this->createMock(Request::class);
        $config = $this->createConfig(['trusted_parameter_name' => 'trusted_flag']);

        $this->requestDataReader
            ->expects($this->once())
            ->method('getRequestValue')
            ->with($this->identicalTo($request), 'trusted_flag')
            ->willReturn($value);

        $returnValue = $config->hasTrustedDeviceParameterInRequest($request);
        $this->assertFalse($returnValue);
    }

    /**
     * @return array<array<string|int|float|bool|null>>
     */
    public static function provideFalseLikeValues(): array
    {
        return [
            [null],
            [false],
            [0],
            [0.0],
            [''],
            ['0'],
            ['false'],
            ['FALSE'],
            ['off'],
            ['no'],
        ];
    }

    #[Test]
    public function getCsrfTokenFromRequest_hasParameter_returnParameterValue(): void
    {
        $request = $this->createMock(Request::class);
        $request->headers = $this->createMock(HeaderBag::class);
        $config = $this->createConfig(['csrf_parameter' => 'csrf_code']);

        $this->requestDataReader
            ->expects($this->once())
            ->method('getRequestValue')
            ->with($this->identicalTo($request), 'csrf_code')
            ->willReturn('csrfCodeValue');

        $returnValue = $config->getCsrfTokenFromRequest($request);
        $this->assertEquals('csrfCodeValue', $returnValue);
    }

    #[Test]
    public function getCsrfTokenFromRequest_hasHeader_returnHeaderValue(): void
    {
        $headers = $this->createMock(HeaderBag::class);
        $headers
            ->expects($this->any())
            ->method('has')
            ->with('X-CSRF-Token')
            ->willReturn(true);
        $headers
            ->expects($this->any())
            ->method('get')
            ->with('X-CSRF-Token')
            ->willReturn('header_csrf_code');

        $request = $this->createMock(Request::class);
        $request->headers = $headers;

        $config = $this->createConfig(['csrf_parameter' => 'csrf_code', 'csrf_header' => 'X-CSRF-Token']);

        $this->requestDataReader
            ->expects($this->never())
            ->method($this->anything());

        $returnValue = $config->getCsrfTokenFromRequest($request);
        $this->assertEquals('header_csrf_code', $returnValue);
    }

    #[Test]
    public function getTimeLimit_optionNotSet_returnDefault(): void
    {
        $this->assertSame(TwoFactorFactory::DEFAULT_TIME_LIMIT, $this->createConfig([])->getTimeLimit());
    }

    #[Test]
    public function getTimeLimit_optionSet_returnThatValue(): void
    {
        $this->assertSame(120, $this->createConfig(['time_limit' => 120])->getTimeLimit());
    }

    #[Test]
    public function getTimeLimit_optionExplicitlyNull_returnNull(): void
    {
        $this->assertNull($this->createConfig(['time_limit' => null])->getTimeLimit());
    }

    #[Test]
    public function getTimeLimit_optionZero_returnNull(): void
    {
        $this->assertNull($this->createConfig(['time_limit' => 0])->getTimeLimit());
    }
}
