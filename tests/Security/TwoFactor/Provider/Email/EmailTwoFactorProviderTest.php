<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\TwoFactor\Provider\Email;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Scheb\TwoFactorBundle\Model\PersisterInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\AuthenticationContextInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\EmailCodeEvents;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorCodeEvent;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Email\EmailTwoFactorProvider;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Email\Generator\CodeGeneratorInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorFormRendererInterface;
use Scheb\TwoFactorBundle\Tests\EventDispatcherTestHelper;
use Scheb\TwoFactorBundle\Tests\TestCase;
use stdClass;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

class EmailTwoFactorProviderTest extends TestCase
{
    use EventDispatcherTestHelper;

    private const string VALID_AUTH_CODE = 'validCode';
    private const string INVALID_AUTH_CODE = 'invalidCode';

    private MockObject&CodeGeneratorInterface $generator;
    private MockObject&PersisterInterface $persister;
    private EmailTwoFactorProvider $provider;

    protected function setUp(): void
    {
        $this->generator = $this->createMock(CodeGeneratorInterface::class);
        $formRenderer = $this->createMock(TwoFactorFormRendererInterface::class);
        $this->eventDispatcher = $this->createMock(EventDispatcherInterface::class);
        $this->persister = $this->createMock(PersisterInterface::class);
        $this->provider = new EmailTwoFactorProvider($this->generator, $formRenderer, $this->eventDispatcher, $this->persister);
    }

    private function createUser(bool $emailAuthEnabled = true, string|null $emailAuthCode = self::VALID_AUTH_CODE): MockObject&UserWithTwoFactorInterface
    {
        $user = $this->createMock(UserWithTwoFactorInterface::class);
        $user
            ->expects($this->any())
            ->method('isEmailAuthEnabled')
            ->willReturn($emailAuthEnabled);
        $user
            ->expects($this->any())
            ->method('getEmailAuthCode')
            ->willReturn($emailAuthCode);

        return $user;
    }

    private function createAuthenticationContext(UserInterface|null $user = null): MockObject&AuthenticationContextInterface
    {
        $authContext = $this->createMock(AuthenticationContextInterface::class);
        $authContext
            ->expects($this->any())
            ->method('getUser')
            ->willReturn($user ?: $this->createUser());

        return $authContext;
    }

    #[Test]
    public function beginAuthentication_twoFactorPossible_returnTrue(): void
    {
        $user = $this->createUser(true);
        $context = $this->createAuthenticationContext($user);

        $returnValue = $this->provider->beginAuthentication($context);
        $this->assertTrue($returnValue);
    }

    #[Test]
    public function beginAuthentication_twoFactorDisabled_returnFalse(): void
    {
        $user = $this->createUser(false);
        $context = $this->createAuthenticationContext($user);

        $returnValue = $this->provider->beginAuthentication($context);
        $this->assertFalse($returnValue);
    }

    #[Test]
    public function beginAuthentication_interfaceNotImplemented_returnFalse(): void
    {
        $user = $this->createMock(UserInterface::class);
        $context = $this->createAuthenticationContext($user);

        $returnValue = $this->provider->beginAuthentication($context);
        $this->assertFalse($returnValue);
    }

    #[Test]
    public function prepareAuthentication_interfaceNotImplemented_doNothing(): void
    {
        $user = new stdClass();

        // Mock the CodeGenerator
        $this->generator
            ->expects($this->never())
            ->method('generateAndSend');

        $this->provider->prepareAuthentication($user);
    }

    #[Test]
    public function prepareAuthentication_interfaceImplemented_codeGenerated(): void
    {
        $user = $this->createUser(true);

        // Mock the CodeGenerator
        $this->generator
            ->expects($this->once())
            ->method('generateAndSend')
            ->with($user);

        $this->provider->prepareAuthentication($user);
    }

    #[Test]
    public function prepareAuthentication_codeGenerated_dispatchSentEvent(): void
    {
        $user = $this->createUser(true);
        $user
            ->expects($this->any())
            ->method('getEmailAuthCode')
            ->willReturn(self::VALID_AUTH_CODE);

        $event = new TwoFactorCodeEvent($user, self::VALID_AUTH_CODE);
        $this->expectDispatchOneEvent($event, EmailCodeEvents::SENT);

        $this->provider->prepareAuthentication($user);
    }

    #[Test]
    public function validateAuthenticationCode_noTwoFactorUser_returnFalse(): void
    {
        $user = new stdClass();
        $returnValue = $this->provider->validateAuthenticationCode($user, 'code');
        $this->assertFalse($returnValue);
    }

    #[Test]
    public function validateAuthenticationCode_validCodeGiven_returnTrue(): void
    {
        $user = $this->createUser();
        $returnValue = $this->provider->validateAuthenticationCode($user, self::VALID_AUTH_CODE);
        $this->assertTrue($returnValue);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideWhitespaceCodes(): iterable
    {
        yield 'spaces' => [' valid Code '];
        yield 'tabs and newlines' => ["\tvalid\nCode\r "];
    }

    #[Test]
    #[DataProvider('provideWhitespaceCodes')]
    public function validateAuthenticationCode_validCodeWithWhitespace_returnTrue(string $code): void
    {
        $user = $this->createUser();
        $returnValue = $this->provider->validateAuthenticationCode($user, $code);
        $this->assertTrue($returnValue);
    }

    #[Test]
    public function validateAuthenticationCode_validCodeGiven_returnFalse(): void
    {
        $user = $this->createUser();
        $returnValue = $this->provider->validateAuthenticationCode($user, self::INVALID_AUTH_CODE);
        $this->assertFalse($returnValue);
    }

    #[Test]
    public function validateAuthenticationCode_validCode_dispatchCheckAndValidEvent(): void
    {
        $user = $this->createUser();

        $event = new TwoFactorCodeEvent($user, self::VALID_AUTH_CODE);
        $this->expectDispatchConsecutiveEvents([
            [$event, EmailCodeEvents::CHECK],
            [$event, EmailCodeEvents::VALID],
        ]);

        $this->provider->validateAuthenticationCode($user, self::VALID_AUTH_CODE);
    }

    #[Test]
    public function validateAuthenticationCode_invalidCode_dispatchCheckAndInvalidEvent(): void
    {
        $user = $this->createUser();

        $event = new TwoFactorCodeEvent($user, self::INVALID_AUTH_CODE);
        $this->expectDispatchConsecutiveEvents([
            [$event, EmailCodeEvents::CHECK],
            [$event, EmailCodeEvents::INVALID],
        ]);

        $this->provider->validateAuthenticationCode($user, self::INVALID_AUTH_CODE);
    }

    #[Test]
    public function validateAuthenticationCode_eventListenerThrowsException_codeNotInStackTrace(): void
    {
        $user = $this->createUser();
        $this->stubDispatchThrowsException();

        $this->assertNotInStackTraceOfException(
            self::VALID_AUTH_CODE,
            fn () => $this->provider->validateAuthenticationCode($user, self::VALID_AUTH_CODE),
        );
    }

    #[Test]
    public function validateAuthenticationCode_validCodeGiven_invalidateCode(): void
    {
        $user = $this->createUser();
        $user
            ->expects($this->once())
            ->method('setEmailAuthCode')
            ->with('');
        $this->persister
            ->expects($this->once())
            ->method('persist')
            ->with($user);

        $this->provider->validateAuthenticationCode($user, self::VALID_AUTH_CODE);
    }

    #[Test]
    public function validateAuthenticationCode_invalidCodeGiven_keepCode(): void
    {
        $user = $this->createUser();
        $user
            ->expects($this->never())
            ->method('setEmailAuthCode');
        $this->persister
            ->expects($this->never())
            ->method('persist');

        $this->provider->validateAuthenticationCode($user, self::INVALID_AUTH_CODE);
    }

    #[Test]
    #[DataProvider('provideEmptyCodes')]
    public function validateAuthenticationCode_noCodeStored_returnFalse(string|null $storedCode, string $givenCode): void
    {
        $user = $this->createUser(true, $storedCode);
        $returnValue = $this->provider->validateAuthenticationCode($user, $givenCode);
        $this->assertFalse($returnValue);
    }

    /**
     * @return array<array<string|null>>
     */
    public static function provideEmptyCodes(): array
    {
        return [
            [null, ''],
            ['', ''],
            ['', ' '],
        ];
    }

    #[Test]
    public function getAuthenticationMethod_always_returnOtp(): void
    {
        $this->assertEquals('otp', $this->provider->getAuthenticationMethod());
    }
}
