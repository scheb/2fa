<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\TwoFactor\Event;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorExpirationListener;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorExpirationHandler;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorFirewallConfig;
use Scheb\TwoFactorBundle\Tests\TestCase;
use Symfony\Component\HttpFoundation\ParameterBag;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

class TwoFactorExpirationListenerTest extends TestCase
{
    private const string FIREWALL_NAME = 'firewallName';
    private const string TARGET_PATH_KEY = '_security.'.self::FIREWALL_NAME.'.target_path';

    private MockObject&TwoFactorFirewallConfig $twoFactorFirewallConfig;
    private MockObject&TokenStorageInterface $tokenStorage;
    private MockObject&TwoFactorExpirationHandler $expirationHandler;
    private MockObject&Request $request;
    private TwoFactorExpirationListener $listener;

    protected function setUp(): void
    {
        $this->twoFactorFirewallConfig = $this->createMock(TwoFactorFirewallConfig::class);
        $this->twoFactorFirewallConfig
            ->expects($this->any())
            ->method('getFirewallName')
            ->willReturn(self::FIREWALL_NAME);

        $this->tokenStorage = $this->createMock(TokenStorageInterface::class);
        $this->expirationHandler = $this->createMock(TwoFactorExpirationHandler::class);
        $this->request = $this->createMock(Request::class);
        $this->request->attributes = new ParameterBag();

        $this->listener = new TwoFactorExpirationListener(
            $this->twoFactorFirewallConfig,
            $this->tokenStorage,
            $this->expirationHandler,
        );
    }

    private function stubHasSession(bool $hasSession): void
    {
        $this->request
            ->expects($this->any())
            ->method('hasSession')
            ->willReturn($hasSession);
    }

    private function stubSession(): void
    {
        $this->stubHasSession(true);
        $this->request
            ->expects($this->any())
            ->method('getSession')
            ->willReturn($this->createMock(SessionInterface::class));
    }

    private function stubToken(TokenInterface $token): void
    {
        $this->tokenStorage
            ->expects($this->any())
            ->method('getToken')
            ->willReturn($token);
    }

    private function stubIsAuthFormPath(bool $isAuthFormRequest, Request|null $request = null): void
    {
        $this->twoFactorFirewallConfig
            ->expects($this->any())
            ->method('isAuthFormRequest')
            ->with($request ?? $this->request)
            ->willReturn($isAuthFormRequest);
    }

    private function expectNotTerminated(): void
    {
        $this->expirationHandler
            ->expects($this->never())
            ->method('terminateIfExpired');
    }

    private function expectTerminateIfExpired(Request $request, TwoFactorTokenInterface $token, bool $expired): void
    {
        $this->expirationHandler
            ->expects($this->once())
            ->method('terminateIfExpired')
            ->with($request, $token)
            ->willReturn($expired);
    }

    private function createRequestEvent(bool $isMainRequest = true, Request|null $request = null): RequestEvent
    {
        $event = $this->createMock(RequestEvent::class);
        $event
            ->expects($this->any())
            ->method('isMainRequest')
            ->willReturn($isMainRequest);
        $event
            ->expects($this->any())
            ->method('getRequest')
            ->willReturn($request ?? $this->request);

        return $event;
    }

    private function createTwoFactorToken(string $firewallName = self::FIREWALL_NAME): MockObject&TwoFactorTokenInterface
    {
        $token = $this->createMock(TwoFactorTokenInterface::class);
        $token
            ->expects($this->any())
            ->method('getFirewallName')
            ->willReturn($firewallName);

        return $token;
    }

    private function createResponseEvent(bool $isMainRequest = true, Request|null $request = null): ResponseEvent
    {
        return new ResponseEvent(
            $this->createMock(HttpKernelInterface::class),
            $request ?? $this->request,
            $isMainRequest ? HttpKernelInterface::MAIN_REQUEST : HttpKernelInterface::SUB_REQUEST,
            new Response(),
        );
    }

    private function triggerExpiredAuthFormRequest(Request $request): void
    {
        $token = $this->createTwoFactorToken();
        $this->stubIsAuthFormPath(true, $request);
        $this->stubToken($token);
        $this->expectTerminateIfExpired($request, $token, true);

        try {
            $this->listener->onKernelRequest($this->createRequestEvent(true, $request));
            $this->fail('Expected AccessDeniedException');
        } catch (AccessDeniedException) {
        }
    }

    #[Test]
    public function onKernelRequest_subRequest_doNothing(): void
    {
        $this->stubHasSession(true);
        $this->stubToken($this->createTwoFactorToken());
        $this->stubIsAuthFormPath(true);
        $this->expectNotTerminated();

        $this->listener->onKernelRequest($this->createRequestEvent(false));
    }

    #[Test]
    public function onKernelRequest_hasNoSession_doNothing(): void
    {
        $this->stubHasSession(false);
        $this->stubToken($this->createTwoFactorToken());
        $this->stubIsAuthFormPath(true);
        $this->expectNotTerminated();

        $this->listener->onKernelRequest($this->createRequestEvent());
    }

    #[Test]
    public function onKernelRequest_isNotAuthFormRequest_doNothing(): void
    {
        $this->stubHasSession(true);
        $this->stubToken($this->createTwoFactorToken());
        $this->stubIsAuthFormPath(false);
        $this->expectNotTerminated();

        $this->listener->onKernelRequest($this->createRequestEvent());
    }

    #[Test]
    public function onKernelRequest_noTwoFactorToken_doNothing(): void
    {
        $this->stubHasSession(true);
        $this->stubToken($this->createMock(TokenInterface::class));
        $this->stubIsAuthFormPath(true);
        $this->expectNotTerminated();

        $this->listener->onKernelRequest($this->createRequestEvent());
    }

    #[Test]
    public function onKernelRequest_tokenOfDifferentFirewall_doNothing(): void
    {
        $this->stubHasSession(true);
        $this->stubIsAuthFormPath(true);
        $this->stubToken($this->createTwoFactorToken('otherFirewall'));
        $this->expectNotTerminated();

        $this->listener->onKernelRequest($this->createRequestEvent());
    }

    #[Test]
    public function onKernelRequest_twoFactorNotExpired_doesNotThrow(): void
    {
        $this->stubSession();
        $token = $this->createTwoFactorToken();
        $this->stubToken($token);
        $this->stubIsAuthFormPath(true);
        $this->expectTerminateIfExpired($this->request, $token, false);

        $this->listener->onKernelRequest($this->createRequestEvent());
    }

    #[Test]
    public function onKernelRequest_twoFactorExpired_throwAccessDeniedException(): void
    {
        $this->stubSession();
        $token = $this->createTwoFactorToken();
        $this->stubToken($token);
        $this->stubIsAuthFormPath(true);
        $this->expectTerminateIfExpired($this->request, $token, true);

        $this->expectException(AccessDeniedException::class);
        $this->expectExceptionMessage('Two-factor authentication time limit exceeded.');

        $this->listener->onKernelRequest($this->createRequestEvent());
    }

    #[Test]
    public function onKernelResponse_expiredWithNoPreviousTargetPath_removesTargetPath(): void
    {
        $request = Request::create('/2fa');
        $session = $this->createMock(SessionInterface::class);
        $request->setSession($session);

        $session
            ->expects($this->once())
            ->method('get')
            ->with(self::TARGET_PATH_KEY)
            ->willReturn(null);
        $session
            ->expects($this->once())
            ->method('remove')
            ->with(self::TARGET_PATH_KEY);

        $this->triggerExpiredAuthFormRequest($request);
        $this->listener->onKernelResponse($this->createResponseEvent(true, $request));
    }

    #[Test]
    public function onKernelResponse_expiredWithPreviousTargetPath_restoresTargetPath(): void
    {
        $request = Request::create('/2fa');
        $session = $this->createMock(SessionInterface::class);
        $request->setSession($session);

        $session
            ->expects($this->once())
            ->method('get')
            ->with(self::TARGET_PATH_KEY)
            ->willReturn('https://example.com/dashboard');
        $session
            ->expects($this->once())
            ->method('set')
            ->with(self::TARGET_PATH_KEY, 'https://example.com/dashboard');

        $this->triggerExpiredAuthFormRequest($request);
        $this->listener->onKernelResponse($this->createResponseEvent(true, $request));
    }

    #[Test]
    public function onKernelResponse_subRequest_doesNothing(): void
    {
        $request = Request::create('/2fa');
        $session = $this->createMock(SessionInterface::class);
        $request->setSession($session);

        $session
            ->expects($this->never())
            ->method('set');
        $session
            ->expects($this->never())
            ->method('remove');

        $this->triggerExpiredAuthFormRequest($request);
        $this->listener->onKernelResponse($this->createResponseEvent(false, $request));
    }

    #[Test]
    public function onKernelResponse_withoutExpiredAttribute_doesNothing(): void
    {
        $request = Request::create('/2fa');
        $session = $this->createMock(SessionInterface::class);
        $request->setSession($session);

        $session
            ->expects($this->never())
            ->method('set');
        $session
            ->expects($this->never())
            ->method('remove');

        $this->listener->onKernelResponse($this->createResponseEvent(true, $request));
    }
}
