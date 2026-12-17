<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\Http\Firewall;

use Override;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\Authorization\TwoFactorAccessDecider;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorExpirationHandler;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorFirewallConfig;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Http\Attribute\FirewallListenerOrder;
use Symfony\Component\Security\Http\Firewall\AbstractListener;
use Symfony\Component\Security\Http\Firewall\AccessListener;
use Symfony\Component\Security\Http\Firewall\FirewallListenerInterface;
use Symfony\Component\Security\Http\Firewall\LogoutListener;

/**
 * Handles access control in the "2fa in progress" phase.
 *
 * @final
 */
#[FirewallListenerOrder(before: AccessListener::class, after: LogoutListener::class)]
class TwoFactorAccessListener extends AbstractListener implements FirewallListenerInterface
{
    public function __construct(
        private readonly TwoFactorFirewallConfig $twoFactorFirewallConfig,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly TwoFactorAccessDecider $twoFactorAccessDecider,
        private readonly TwoFactorExpirationHandler $expirationHandler,
    ) {
    }

    public function supports(Request $request): bool|null
    {
        // When the path is explicitly configured for anonymous access, no need to check access (important for lazy
        // firewalls, to prevent the response cache control to be flagged "private")
        return !$this->twoFactorAccessDecider->isPubliclyAccessible($request);
    }

    public function authenticate(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if ($this->twoFactorFirewallConfig->isCheckPathRequest($request)) {
            return;
        }

        if ($this->twoFactorFirewallConfig->isAuthFormRequest($request)) {
            return;
        }

        // When the firewall is lazy, the token is not initialized in the "supports" stage, so this check does only work
        // within the "authenticate" stage.
        $token = $this->tokenStorage->getToken();
        if (!$token instanceof TwoFactorTokenInterface) {
            // No need to check for firewall name here, the listener is bound to the firewall context
            return;
        }

        if ($this->expirationHandler->terminateIfExpired($request, $token)) {
            $exception = new AccessDeniedException('Two-factor authentication time limit exceeded.');
            $exception->setSubject($request);

            throw $exception;
        }

        if (!$this->twoFactorAccessDecider->isAccessible($request, $token)) {
            $exception = new AccessDeniedException('User is in a two-factor authentication process.');
            $exception->setSubject($request);

            throw $exception;
        }
    }

    #[Override]
    public static function getPriority(): int
    {
        // When the class is injected via FirewallListenerFactoryInterface
        //        // Inject before Symfony's AccessListener (-255) and after the LogoutListener (-127)
        return -191;
    }
}
