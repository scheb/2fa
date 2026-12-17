<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\TwoFactor;

use DateTimeImmutable;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvent;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvents;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use function is_int;

/**
 * Checks whether the 2FA phase has exceeded its configured time limit and terminates the session if expired.
 *
 * @final
 */
class TwoFactorExpirationHandler
{
    private readonly LoggerInterface $logger;

    public function __construct(
        private readonly TwoFactorFirewallContext $twoFactorFirewallContext,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly EventDispatcherInterface $eventDispatcher,
        private readonly ClockInterface|null $clock = null,
        LoggerInterface|null $logger = null,
    ) {
        $this->logger = $logger ?? new NullLogger();
    }

    public function terminateIfExpired(Request $request, TwoFactorTokenInterface $token): bool
    {
        $timeLimit = $this->twoFactorFirewallContext->getFirewallConfig($token->getFirewallName())->getTimeLimit();
        if (null === $timeLimit) {
            return false;
        }

        if (!$token->hasAttribute(TwoFactorTokenInterface::ATTRIBUTE_NAME_INITIATED_AT)) {
            return false;
        }

        $initiatedAt = $token->getAttribute(TwoFactorTokenInterface::ATTRIBUTE_NAME_INITIATED_AT);
        if (!is_int($initiatedAt)) {
            return false;
        }

        $now = ($this->clock?->now() ?? new DateTimeImmutable())->getTimestamp();
        if ($now - $initiatedAt < $timeLimit) {
            return false;
        }

        $this->tokenStorage->setToken(null);
        if ($request->hasSession()) {
            // Rotate the session ID and destroy the old entry while keeping session attributes
            // and other firewalls' tokens intact.
            $request->getSession()->migrate(true);
        }

        $this->logger->info('Two-factor authentication time limit exceeded, terminating 2FA session.', [
            'username' => $token->getUserIdentifier(),
            'firewall' => $token->getFirewallName(),
        ]);

        $event = new TwoFactorAuthenticationEvent($request, $token);
        $this->eventDispatcher->dispatch($event, TwoFactorAuthenticationEvents::EXPIRED);

        return true;
    }
}
