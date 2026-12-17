<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\TwoFactor;

use DateTimeImmutable;
use Lcobucci\Clock\FrozenClock;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvent;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvents;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorExpirationHandler;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorFirewallConfig;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorFirewallContext;
use Scheb\TwoFactorBundle\Tests\EventDispatcherTestHelper;
use Scheb\TwoFactorBundle\Tests\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

class TwoFactorExpirationHandlerTest extends TestCase
{
    use EventDispatcherTestHelper;

    private const string FIREWALL_NAME = 'firewallName';
    private const int NOW = 1000;
    private const int TIME_LIMIT = 300;

    private MockObject&TwoFactorFirewallConfig $firewallConfig;
    private MockObject&TokenStorageInterface $tokenStorage;
    private MockObject&LoggerInterface $logger;
    private MockObject&SessionInterface $session;
    private MockObject&Request $request;
    private TwoFactorExpirationHandler $expirationHandler;

    protected function setUp(): void
    {
        $this->firewallConfig = $this->createMock(TwoFactorFirewallConfig::class);
        $firewallContext = $this->createMock(TwoFactorFirewallContext::class);
        $firewallContext
            ->expects($this->any())
            ->method('getFirewallConfig')
            ->with(self::FIREWALL_NAME)
            ->willReturn($this->firewallConfig);

        $this->tokenStorage = $this->createMock(TokenStorageInterface::class);
        $this->eventDispatcher = $this->createMock(EventDispatcherInterface::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        $this->session = $this->createMock(SessionInterface::class);
        $this->request = $this->createMock(Request::class);
        $this->request
            ->expects($this->any())
            ->method('hasSession')
            ->willReturn(true);
        $this->request
            ->expects($this->any())
            ->method('getSession')
            ->willReturn($this->session);

        $clock = new FrozenClock(new DateTimeImmutable('@'.self::NOW));
        $this->expirationHandler = new TwoFactorExpirationHandler(
            $firewallContext,
            $this->tokenStorage,
            $this->eventDispatcher,
            $clock,
            $this->logger,
        );
    }

    private function createTwoFactorToken(mixed $initiatedAt = self::NOW - self::TIME_LIMIT): MockObject&TwoFactorTokenInterface
    {
        $token = $this->createMock(TwoFactorTokenInterface::class);
        $token
            ->expects($this->any())
            ->method('getFirewallName')
            ->willReturn(self::FIREWALL_NAME);
        $token
            ->expects($this->any())
            ->method('getUserIdentifier')
            ->willReturn('user@example.com');
        $token
            ->expects($this->any())
            ->method('hasAttribute')
            ->with(TwoFactorTokenInterface::ATTRIBUTE_NAME_INITIATED_AT)
            ->willReturn(null !== $initiatedAt);
        $token
            ->expects($this->any())
            ->method('getAttribute')
            ->with(TwoFactorTokenInterface::ATTRIBUTE_NAME_INITIATED_AT)
            ->willReturn($initiatedAt);

        return $token;
    }

    private function stubTimeLimit(int|null $timeLimit): void
    {
        $this->firewallConfig
            ->expects($this->once())
            ->method('getTimeLimit')
            ->willReturn($timeLimit);
    }

    private function expectNotTerminated(): void
    {
        $this->tokenStorage
            ->expects($this->never())
            ->method('setToken');
        $this->session
            ->expects($this->never())
            ->method('migrate');
        $this->expectNotDispatchEvent();
    }

    private function expectTokenCleared(): void
    {
        $this->tokenStorage
            ->expects($this->once())
            ->method('setToken')
            ->with(null);
    }

    private function expectExpiredEventDispatched(Request $request, TwoFactorTokenInterface $token): void
    {
        $this->expectDispatchOneEvent(
            $this->callback(function (mixed $event) use ($request, $token): bool {
                $this->assertInstanceOf(TwoFactorAuthenticationEvent::class, $event);
                $this->assertSame($request, $event->getRequest());
                $this->assertSame($token, $event->getToken());

                return true;
            }),
            TwoFactorAuthenticationEvents::EXPIRED,
        );
    }

    #[Test]
    public function terminateIfExpired_timeLimitNull_returnFalse(): void
    {
        $this->stubTimeLimit(null);
        $this->expectNotTerminated();

        $result = $this->expirationHandler->terminateIfExpired($this->request, $this->createTwoFactorToken(0));
        $this->assertFalse($result);
    }

    #[Test]
    public function terminateIfExpired_missingInitiatedAtAttribute_returnFalse(): void
    {
        $this->stubTimeLimit(self::TIME_LIMIT);
        $this->expectNotTerminated();

        $result = $this->expirationHandler->terminateIfExpired($this->request, $this->createTwoFactorToken(null));
        $this->assertFalse($result);
    }

    #[Test]
    public function terminateIfExpired_nonIntegerInitiatedAtAttribute_returnFalse(): void
    {
        $this->stubTimeLimit(self::TIME_LIMIT);
        $this->expectNotTerminated();

        $result = $this->expirationHandler->terminateIfExpired($this->request, $this->createTwoFactorToken('invalid'));
        $this->assertFalse($result);
    }

    #[Test]
    public function terminateIfExpired_withinTimeLimit_returnFalse(): void
    {
        $this->stubTimeLimit(self::TIME_LIMIT);
        $this->expectNotTerminated();

        $result = $this->expirationHandler->terminateIfExpired(
            $this->request,
            $this->createTwoFactorToken(self::NOW - self::TIME_LIMIT + 1),
        );
        $this->assertFalse($result);
    }

    #[Test]
    public function terminateIfExpired_atTimeLimit_migratesSessionLogsAndDispatchesEvent(): void
    {
        $this->stubTimeLimit(self::TIME_LIMIT);

        $token = $this->createTwoFactorToken(self::NOW - self::TIME_LIMIT);

        $this->expectTokenCleared();
        $this->session
            ->expects($this->once())
            ->method('migrate')
            ->with(true);
        $this->logger
            ->expects($this->once())
            ->method('info')
            ->with(
                'Two-factor authentication time limit exceeded, terminating 2FA session.',
                ['username' => 'user@example.com', 'firewall' => self::FIREWALL_NAME],
            );
        $this->expectExpiredEventDispatched($this->request, $token);

        $result = $this->expirationHandler->terminateIfExpired($this->request, $token);
        $this->assertTrue($result);
    }

    #[Test]
    public function terminateIfExpired_withoutSession_clearsTokenAndDispatchesEvent(): void
    {
        $this->stubTimeLimit(self::TIME_LIMIT);

        $request = $this->createMock(Request::class);
        $request
            ->expects($this->once())
            ->method('hasSession')
            ->willReturn(false);
        $request
            ->expects($this->never())
            ->method('getSession');

        $token = $this->createTwoFactorToken(self::NOW - self::TIME_LIMIT);

        $this->expectTokenCleared();
        $this->expectExpiredEventDispatched($request, $token);

        $result = $this->expirationHandler->terminateIfExpired($request, $token);
        $this->assertTrue($result);
    }
}
