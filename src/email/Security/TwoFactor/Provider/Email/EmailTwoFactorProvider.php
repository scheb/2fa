<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Email;

use Scheb\TwoFactorBundle\Model\Email\TwoFactorInterface;
use Scheb\TwoFactorBundle\Model\PersisterInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\AuthenticationContextInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\EmailCodeEvents;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorCodeEvent;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\AuthenticationMethodProviderInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Email\Generator\CodeGeneratorInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorFormRendererInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorProviderInterface;
use SensitiveParameter;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use function hash_equals;
use function preg_replace;

/**
 * @final
 */
class EmailTwoFactorProvider implements TwoFactorProviderInterface, AuthenticationMethodProviderInterface
{
    public function __construct(
        private readonly CodeGeneratorInterface $codeGenerator,
        private readonly TwoFactorFormRendererInterface $formRenderer,
        private readonly EventDispatcherInterface $eventDispatcher,
        private readonly PersisterInterface|null $persister = null,
    ) {
    }

    public function beginAuthentication(AuthenticationContextInterface $context): bool
    {
        // Check if user can do email authentication
        $user = $context->getUser();

        return $user instanceof TwoFactorInterface && $user->isEmailAuthEnabled();
    }

    public function needsPreparation(): bool
    {
        return true;
    }

    public function prepareAuthentication(object $user): void
    {
        if (!$user instanceof TwoFactorInterface) {
            return;
        }

        $this->codeGenerator->generateAndSend($user);

        $event = new TwoFactorCodeEvent($user, $user->getEmailAuthCode() ?? '');
        $this->eventDispatcher->dispatch($event, EmailCodeEvents::SENT);
    }

    public function validateAuthenticationCode(
        object $user,
        #[SensitiveParameter]
        string $authenticationCode,
    ): bool {
        if (!$user instanceof TwoFactorInterface) {
            return false;
        }

        // An empty code is the marker for "the code was used", it must never be accepted
        $currentAuthCode = $user->getEmailAuthCode();
        if (null === $currentAuthCode || '' === $currentAuthCode) {
            return false;
        }

        $event = new TwoFactorCodeEvent($user, $authenticationCode);
        $this->eventDispatcher->dispatch($event, EmailCodeEvents::CHECK);

        // Strip any user added whitespace
        $authenticationCode = preg_replace('/\s+/', '', $authenticationCode) ?? $authenticationCode;
        $isValid = hash_equals($currentAuthCode, $authenticationCode);
        $this->eventDispatcher->dispatch($event, $isValid ? EmailCodeEvents::VALID : EmailCodeEvents::INVALID);

        if ($isValid) {
            $this->invalidateCode($user);
        }

        return $isValid;
    }

    /**
     * The code is a one-time password, it must not be accepted a second time. Otherwise it would stay valid until
     * the next code is generated, which lets anyone holding a pending two-factor authentication reuse it.
     */
    private function invalidateCode(TwoFactorInterface $user): void
    {
        $user->setEmailAuthCode('');
        $this->persister?->persist($user);
    }

    public function getFormRenderer(): TwoFactorFormRendererInterface
    {
        return $this->formRenderer;
    }

    public function getAuthenticationMethod(): string
    {
        // AuthenticationMethod::ONE_TIME_PASSWORD of Symfony 8.2, which cannot be referenced on older versions
        return 'otp';
    }
}
