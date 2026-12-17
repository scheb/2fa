<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\Http\Authenticator;

use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\Http\Authentication\AuthenticationRequiredHandlerInterface;
use Scheb\TwoFactorBundle\Security\Http\Authenticator\Passport\Badge\TrustedDeviceBadge;
use Scheb\TwoFactorBundle\Security\Http\Authenticator\Passport\Credentials\TwoFactorCodeCredentials;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvent;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvents;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorExpirationHandler;
use Scheb\TwoFactorBundle\Security\TwoFactor\TwoFactorFirewallConfig;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationFailureHandlerInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationSuccessHandlerInterface;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\InteractiveAuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\CsrfTokenBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\RememberMeBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Symfony\Contracts\Service\ResetInterface;
use function assert;
use function class_exists;
use function count;
use function hash_hmac;
use function spl_object_id;

/**
 * @final
 */
class TwoFactorAuthenticator implements AuthenticatorInterface, InteractiveAuthenticatorInterface, ResetInterface
{
    public const string FLAG_2FA_COMPLETE = '2fa_complete';

    private readonly LoggerInterface $logger;
    /** @var TwoFactorTokenInterface[] */
    private array $onCompleteTokens = [];

    public function __construct(
        private readonly TwoFactorFirewallConfig $twoFactorFirewallConfig,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly AuthenticationSuccessHandlerInterface $successHandler,
        private readonly AuthenticationFailureHandlerInterface $failureHandler,
        private readonly AuthenticationRequiredHandlerInterface $authenticationRequiredHandler,
        private readonly EventDispatcherInterface $eventDispatcher,
        private readonly TwoFactorExpirationHandler $expirationHandler,
        LoggerInterface|null $logger = null,
        private readonly string $throttlingSecret = '',
    ) {
        $this->logger = $logger ?? new NullLogger();
    }

    public function reset(): void
    {
        $this->onCompleteTokens = [];
    }

    public function supports(Request $request): bool|null
    {
        return $this->twoFactorFirewallConfig->isCheckPathRequest($request);
    }

    public function authenticate(Request $request): Passport
    {
        // When the firewall is lazy, the token is not initialized in the "supports" stage, so this check does only work
        // within the "authenticate" stage.
        $currentToken = $this->tokenStorage->getToken();
        if (!$currentToken instanceof TwoFactorTokenInterface) {
            // This should only happen when the check path is called outside of a 2fa process
            // access_control can't handle this, as it's called after the authenticator
            throw new AccessDeniedException('User is not in a two-factor authentication process.');
        }

        if ($currentToken->getFirewallName() !== $this->twoFactorFirewallConfig->getFirewallName()) {
            // Firewalls sharing a security context see each other's token. The two-factor process must be completed on
            // the firewall it was started on, otherwise the wrong firewall's configuration and listeners would apply.
            throw new AccessDeniedException('User is in a two-factor authentication process of a different firewall.');
        }

        if ($this->expirationHandler->terminateIfExpired($request, $currentToken)) {
            $exception = new AccessDeniedException('Two-factor authentication time limit exceeded.');
            $exception->setSubject($request);

            throw $exception;
        }

        $this->dispatchTwoFactorAuthenticationEvent(TwoFactorAuthenticationEvents::ATTEMPT, $request, $currentToken);

        $credentials = new TwoFactorCodeCredentials($currentToken, $this->twoFactorFirewallConfig->getAuthCodeFromRequest($request));
        $userLoader = (static fn (): UserInterface => $currentToken->getUser());
        $userBadge = new UserBadge($this->getThrottlingIdentifier($currentToken), $userLoader);
        $passport = new Passport($userBadge, $credentials, []);
        if ($currentToken->hasAttribute(TwoFactorTokenInterface::ATTRIBUTE_NAME_USE_REMEMBER_ME)) {
            $rememberMeBadge = new RememberMeBadge();
            $rememberMeBadge->enable();
            $passport->addBadge($rememberMeBadge);
        }

        if ($this->twoFactorFirewallConfig->isCsrfProtectionEnabled()) {
            $tokenValue = $this->twoFactorFirewallConfig->getCsrfTokenFromRequest($request);
            $tokenId = $this->twoFactorFirewallConfig->getCsrfTokenId();
            $passport->addBadge(new CsrfTokenBadge($tokenId, $tokenValue));
        }

        // Make sure the trusted device package is installed
        if (class_exists(TrustedDeviceBadge::class) && $this->shouldSetTrustedDevice($request, $passport)) {
            $passport->addBadge(new TrustedDeviceBadge());
        }

        return $passport;
    }

    /**
     * Login throttling counts the attempts by the identifier of the user badge and resets that count on every successful
     * login, which the first factor is as well. The two-factor codes need a count which only a valid code resets. With
     * multi-factor authentication there is one count per provider, since completing a provider is a successful login, too.
     */
    private function getThrottlingIdentifier(TwoFactorTokenInterface $token): string
    {
        $provider = $this->twoFactorFirewallConfig->isMultiFactor() ? (string) $token->getCurrentTwoFactorProvider() : '';

        // Hashed with a secret, so no user can have it as their identifier and reset the count by logging in
        return hash_hmac('sha256', $provider."\0".$token->getUserIdentifier(), $this->throttlingSecret);
    }

    private function shouldSetTrustedDevice(Request $request, Passport $passport): bool
    {
        return $this->twoFactorFirewallConfig->hasTrustedDeviceParameterInRequest($request)
            || (
                $this->twoFactorFirewallConfig->isRememberMeSetsTrusted()
                && $passport->hasBadge(RememberMeBadge::class)
            );
    }

    public function createToken(Passport $passport, string $firewallName): TokenInterface
    {
        $credentialsBadge = $passport->getBadge(TwoFactorCodeCredentials::class);
        assert($credentialsBadge instanceof TwoFactorCodeCredentials);
        $twoFactorToken = $credentialsBadge->getTwoFactorToken();

        if ($this->isAuthenticationComplete($twoFactorToken)) {
            $authenticatedToken = $twoFactorToken->getAuthenticatedToken(); // Authentication complete, unwrap the token
            $authenticatedToken->setAttribute(self::FLAG_2FA_COMPLETE, true);

            // Backwards compatibility for bundle version <=8
            // Remember the token to set the provider complete in onAuthenticationSuccess
            $this->onCompleteTokens[spl_object_id($authenticatedToken)] = $twoFactorToken;

            return $authenticatedToken;
        }

        return $twoFactorToken;
    }

    private function isAuthenticationComplete(TwoFactorTokenInterface $token): bool
    {
        return !$this->twoFactorFirewallConfig->isMultiFactor()
            || $token->allTwoFactorProvidersAuthenticated()
            // The current provider is the last provider. It will be completed in onAuthenticationSuccess.
            || 1 === count($token->getTwoFactorProviders());
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response|null
    {
        $this->logger->info('User has been two-factor authenticated successfully.', ['username' => $token->getUserIdentifier()]);
        $this->dispatchTwoFactorAuthenticationEvent(TwoFactorAuthenticationEvents::SUCCESS, $request, $token);

        // When it's still a TwoFactorTokenInterface, keep showing the auth form
        if ($token instanceof TwoFactorTokenInterface) {
            $currentProvider = $token->getCurrentTwoFactorProvider();
            if (null !== $currentProvider) {
                $token->setTwoFactorProviderComplete($currentProvider);
            }

            $this->dispatchTwoFactorAuthenticationEvent(TwoFactorAuthenticationEvents::REQUIRE, $request, $token);

            return $this->authenticationRequiredHandler->onAuthenticationRequired($request, $token);
        }

        // Backwards compatibility for bundle version <=8
        // In case the two-factor process was completed, $token is no longer a TwoFactorToken
        // Set the provider completed on the remembered TwoFactorToken
        $twoFactorToken = $this->onCompleteTokens[spl_object_id($token)] ?? null;
        if (null !== $twoFactorToken) {
            $currentProvider = $twoFactorToken->getCurrentTwoFactorProvider();
            if (null !== $currentProvider) {
                $twoFactorToken->setTwoFactorProviderComplete($currentProvider);
            }

            unset($this->onCompleteTokens[spl_object_id($token)]);
        }

        $this->dispatchTwoFactorAuthenticationEvent(TwoFactorAuthenticationEvents::COMPLETE, $request, $token);

        return $this->successHandler->onAuthenticationSuccess($request, $token);
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response|null
    {
        $currentToken = $this->tokenStorage->getToken();
        assert($currentToken instanceof TwoFactorTokenInterface);
        $this->logger->info('Two-factor authentication request failed.', ['exception' => $exception]);
        $this->dispatchTwoFactorAuthenticationEvent(TwoFactorAuthenticationEvents::FAILURE, $request, $currentToken);

        return $this->failureHandler->onAuthenticationFailure($request, $exception);
    }

    private function dispatchTwoFactorAuthenticationEvent(string $eventType, Request $request, TokenInterface $token): void
    {
        $event = new TwoFactorAuthenticationEvent($request, $token);
        $this->eventDispatcher->dispatch($event, $eventType);
    }

    public function isInteractive(): bool
    {
        return true;
    }
}
