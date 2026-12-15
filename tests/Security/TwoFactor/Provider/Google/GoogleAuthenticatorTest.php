<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\TwoFactor\Provider\Google;

use OTPHP\TOTPInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Scheb\TwoFactorBundle\Model\Google\TwoFactorInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\GoogleAuthenticatorCodeEvents;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorCodeEvent;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google\GoogleAuthenticator;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google\GoogleTotpFactory;
use Scheb\TwoFactorBundle\Tests\EventDispatcherTestHelper;
use Scheb\TwoFactorBundle\Tests\TestCase;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use function strlen;

class GoogleAuthenticatorTest extends TestCase
{
    use EventDispatcherTestHelper;

    private const string VALID_AUTH_CODE = 'validCode';
    private const string INVALID_AUTH_CODE = 'invalidCode';

    private MockObject&TwoFactorInterface $user;
    private MockObject&GoogleTotpFactory $totpFactory;
    private MockObject&TOTPInterface $totp;
    private GoogleAuthenticator $authenticator;

    protected function setUp(): void
    {
        $this->user = $this->createMock(TwoFactorInterface::class);
        $this->totp = $this->createMock(TOTPInterface::class);
        $this->eventDispatcher = $this->createMock(EventDispatcherInterface::class);

        $this->totpFactory = $this->createMock(GoogleTotpFactory::class);
        $this->totpFactory
            ->expects($this->any())
            ->method('createTotpForUser')
            ->with($this->user)
            ->willReturn($this->totp);

        $this->authenticator = new GoogleAuthenticator($this->totpFactory, $this->eventDispatcher, 123);
    }

    #[Test]
    #[DataProvider('provideCheckCodeData')]
    public function checkCode_validateCode_returnBoolean(string $code, bool $expectedReturnValue): void
    {
        $this->totp
            ->expects($this->once())
            ->method('verify')
            ->with($code)
            ->willReturn($expectedReturnValue);

        $returnValue = $this->authenticator->checkCode($this->user, $code);
        $this->assertEquals($expectedReturnValue, $returnValue);
    }

    #[Test]
    public function checkCode_validCode_dispatchCheckAndValidEvent(): void
    {
        $this->totp
            ->method('verify')
            ->willReturn(true);

        $event = new TwoFactorCodeEvent($this->user, self::VALID_AUTH_CODE);
        $this->expectDispatchConsecutiveEvents([
            [$event, GoogleAuthenticatorCodeEvents::CHECK],
            [$event, GoogleAuthenticatorCodeEvents::VALID],
        ]);

        $this->authenticator->checkCode($this->user, self::VALID_AUTH_CODE);
    }

    #[Test]
    public function checkCode_invalidCode_dispatchCheckAndInvalidEvent(): void
    {
        $this->totp
            ->method('verify')
            ->willReturn(false);

        $event = new TwoFactorCodeEvent($this->user, self::INVALID_AUTH_CODE);
        $this->expectDispatchConsecutiveEvents([
            [$event, GoogleAuthenticatorCodeEvents::CHECK],
            [$event, GoogleAuthenticatorCodeEvents::INVALID],
        ]);

        $this->authenticator->checkCode($this->user, self::INVALID_AUTH_CODE);
    }

    /**
     * @return array<array<mixed>>
     */
    public static function provideCheckCodeData(): array
    {
        return [
            [self::VALID_AUTH_CODE, true],
            [self::INVALID_AUTH_CODE, false],
        ];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideWhitespaceCodes(): iterable
    {
        yield 'spaces' => [' 123 456 '];
        yield 'tabs and newlines' => ["\t123\n456\r "];
    }

    #[Test]
    #[DataProvider('provideWhitespaceCodes')]
    public function checkCode_codeWithWhitespace_stripWhitespaceBeforeCheck(string $code): void
    {
        $this->totp
            ->expects($this->once())
            ->method('verify')
            ->with('123456', null, 123)
            ->willReturn(true);

        $this->authenticator->checkCode($this->user, $code);
    }

    #[Test]
    public function checkCode_eventListenerThrowsException_codeNotInStackTrace(): void
    {
        $this->stubDispatchThrowsException();

        $this->assertNotInStackTraceOfException(
            self::VALID_AUTH_CODE,
            fn () => $this->authenticator->checkCode($this->user, self::VALID_AUTH_CODE),
        );
    }

    #[Test]
    public function getQRContent_getContentForQrCode_returnUri(): void
    {
        $this->totp
            ->expects($this->once())
            ->method('getProvisioningUri')
            ->willReturn('QRCodeContent');

        $returnValue = $this->authenticator->getQRContent($this->user);
        $this->assertEquals('QRCodeContent', $returnValue);
    }

    #[Test]
    public function generateSecret_getRandomSecretCode_returnString(): void
    {
        $returnValue = $this->authenticator->generateSecret();
        $this->assertEquals(52, strlen($returnValue));
    }
}
