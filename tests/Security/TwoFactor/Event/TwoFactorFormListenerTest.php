<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\TwoFactor\Event;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvent;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvents;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorFormListener;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorFirewallConfig;
use Scheb\TwoFactorBundle\Tests\EventDispatcherTestHelper;
use Scheb\TwoFactorBundle\Tests\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;

class TwoFactorFormListenerTest extends TestCase
{
    use EventDispatcherTestHelper;

    private MockObject|TwoFactorFirewallConfig $twoFactorFirewallConfig;
    private MockObject|TokenStorageInterface $tokenStorage;
    private MockObject|Request $request;
    private TwoFactorFormListener $listener;

    protected function setUp(): void
    {
        $this->twoFactorFirewallConfig = $this->createMock(TwoFactorFirewallConfig::class);
        $this->tokenStorage = $this->createMock(TokenStorageInterface::class);
        $this->eventDispatcher = $this->createMock(EventDispatcherInterface::class);
        $this->request = $this->createMock(Request::class);

        $this->listener = new TwoFactorFormListener($this->twoFactorFirewallConfig, $this->tokenStorage, $this->eventDispatcher);
    }

    private function stubHasSession(bool $hasSession): void
    {
        $this->request
            ->expects($this->any())
            ->method('hasSession')
            ->willReturn($hasSession);
    }

    private function stubToken(string $className): void
    {
        $this->tokenStorage
            ->expects($this->any())
            ->method('getToken')
            ->willReturn($this->createMock($className));
    }

    private function stubIsAuthFormPath(bool $isAuthFormRequest): void
    {
        $this->twoFactorFirewallConfig
            ->expects($this->any())
            ->method('isAuthFormRequest')
            ->with($this->request)
            ->willReturn($isAuthFormRequest);
    }

    private function createRequestEvent(bool $isMainRequest = true): RequestEvent
    {
        $event = $this->createMock(RequestEvent::class);
        $event
            ->expects($this->any())
            ->method('isMainRequest')
            ->willReturn($isMainRequest);
        $event
            ->expects($this->any())
            ->method('getRequest')
            ->willReturn($this->request);

        return $event;
    }

    #[Test]
    public function onKernelRequest_isNotMainRequest_doNothing(): void
    {
        $this->stubHasSession(true);
        $this->stubToken(TwoFactorTokenInterface::class);
        $this->stubIsAuthFormPath(true);

        $this->expectNotDispatchEvent();

        $this->listener->onKernelRequest($this->createRequestEvent(false));
    }

    #[Test]
    public function onKernelRequest_hasNoSession_doNothing(): void
    {
        $this->stubHasSession(false);
        $this->stubToken(TwoFactorTokenInterface::class);
        $this->stubIsAuthFormPath(true);

        $this->expectNotDispatchEvent();

        $this->listener->onKernelRequest($this->createRequestEvent());
    }

    #[Test]
    public function onKernelRequest_noTwoFactorToken_doNothing(): void
    {
        $this->stubHasSession(true);
        $this->stubToken(TokenInterface::class);
        $this->stubIsAuthFormPath(true);

        $this->expectNotDispatchEvent();

        $this->listener->onKernelRequest($this->createRequestEvent());
    }

    #[Test]
    public function onKernelRequest_isNotAuthFormRequest_doNothing(): void
    {
        $this->stubHasSession(true);
        $this->stubToken(TwoFactorTokenInterface::class);
        $this->stubIsAuthFormPath(false);

        $this->expectNotDispatchEvent();

        $this->listener->onKernelRequest($this->createRequestEvent());
    }

    #[Test]
    public function onKernelRequest_isAuthFormRequest_dispatchFormEvent(): void
    {
        $this->stubHasSession(true);
        $this->stubToken(TwoFactorTokenInterface::class);
        $this->stubIsAuthFormPath(true);

        $this->expectDispatchOneEvent(
            $this->isInstanceOf(TwoFactorAuthenticationEvent::class),
            TwoFactorAuthenticationEvents::FORM,
        );

        $this->listener->onKernelRequest($this->createRequestEvent());
    }
}
