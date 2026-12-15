<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google;

use Scheb\TwoFactorBundle\Model\Google\TwoFactorInterface;
use SensitiveParameter;

interface GoogleAuthenticatorInterface
{
    /**
     * Validates the code, which was entered by the user.
     */
    public function checkCode(
        TwoFactorInterface $user,
        #[SensitiveParameter]
        string $code,
    ): bool;

    /**
     * Generate the content for a QR-Code to be scanned by Google Authenticator.
     */
    public function getQRContent(TwoFactorInterface $user): string;

    /**
     * Generate a new secret for Google Authenticator.
     */
    public function generateSecret(): string;
}
