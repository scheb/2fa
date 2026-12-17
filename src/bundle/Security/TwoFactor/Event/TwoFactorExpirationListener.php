<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\TwoFactor\Event;

use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorExpirationHandler;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorFirewallConfig;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Http\Util\TargetPathTrait;
use function is_string;

/**
 * Enforces the 2FA time limit on the auth form route and prevents saving auth_form_path as target_path on expiration.
 *
 * @final
 */
class TwoFactorExpirationListener implements EventSubscriberInterface
{
    use TargetPathTrait;

    // Must run before TwoFactorFormListener (priority 0) so TwoFactorAuthenticationEvents::FORM is not dispatched when expired
    public const int REQUEST_LISTENER_PRIORITY = 1;

    // Runs before ContextListener (priority 0) after ExceptionListener has saved auth_form_path as target_path
    public const int RESPONSE_LISTENER_PRIORITY = 1;

    private const string EXPIRED_TARGET_PATH_ATTRIBUTE = '_scheb_two_factor_expired_target_path';

    public function __construct(
        private readonly TwoFactorFirewallConfig $twoFactorFirewallConfig,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly TwoFactorExpirationHandler $expirationHandler,
    ) {
    }

    public function onKernelRequest(RequestEvent $requestEvent): void
    {
        if (!$requestEvent->isMainRequest()) {
            return;
        }

        $request = $requestEvent->getRequest();
        if (!$request->hasSession()) {
            return;
        }

        if (!$this->twoFactorFirewallConfig->isAuthFormRequest($request)) {
            return;
        }

        $token = $this->tokenStorage->getToken();
        if (!$token instanceof TwoFactorTokenInterface) {
            return;
        }

        if ($token->getFirewallName() !== $this->twoFactorFirewallConfig->getFirewallName()) {
            return;
        }

        $firewallName = $this->twoFactorFirewallConfig->getFirewallName();
        $previousTargetPath = $this->getTargetPath($request->getSession(), $firewallName);

        if ($this->expirationHandler->terminateIfExpired($request, $token)) {
            $request->attributes->set($this->getExpiredTargetPathAttributeName(), $previousTargetPath ?? '');

            $exception = new AccessDeniedException('Two-factor authentication time limit exceeded.');
            $exception->setSubject($request);

            throw $exception;
        }
    }

    public function onKernelResponse(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();
        $attributeName = $this->getExpiredTargetPathAttributeName();
        if (!$request->attributes->has($attributeName) || !$request->hasSession()) {
            return;
        }

        $firewallName = $this->twoFactorFirewallConfig->getFirewallName();
        $previousTargetPath = $request->attributes->get($attributeName);
        $request->attributes->remove($attributeName);

        // Symfony's ExceptionListener saves the current GET /2fa URI as target_path on AccessDeniedException.
        // Restore the pre-2FA target path (or remove it) so re-login does not redirect to /2fa and trigger a 403.
        if (is_string($previousTargetPath) && '' !== $previousTargetPath) {
            $this->saveTargetPath($request->getSession(), $firewallName, $previousTargetPath);
        } else {
            $this->removeTargetPath($request->getSession(), $firewallName);
        }
    }

    private function getExpiredTargetPathAttributeName(): string
    {
        return self::EXPIRED_TARGET_PATH_ATTRIBUTE.'.'.$this->twoFactorFirewallConfig->getFirewallName();
    }

    /**
     * {@inheritDoc}
     */
    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['onKernelRequest', self::REQUEST_LISTENER_PRIORITY],
            KernelEvents::RESPONSE => ['onKernelResponse', self::RESPONSE_LISTENER_PRIORITY],
        ];
    }
}
