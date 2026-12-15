<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\TwoFactor\Backup;

use SensitiveParameter;

interface BackupCodeManagerInterface
{
    /**
     * Check if the code is a valid backup code of the user.
     */
    public function isBackupCode(
        object $user,
        #[SensitiveParameter]
        string $code,
    ): bool;

    /**
     * Invalidate a backup code from a user.
     */
    public function invalidateBackupCode(
        object $user,
        #[SensitiveParameter]
        string $code,
    ): void;
}
