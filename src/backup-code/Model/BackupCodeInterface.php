<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Model;

use SensitiveParameter;

interface BackupCodeInterface
{
    /**
     * Check if it is a valid backup code.
     */
    public function isBackupCode(
        #[SensitiveParameter]
        string $code,
    ): bool;

    /**
     * Invalidate a backup code.
     */
    public function invalidateBackupCode(
        #[SensitiveParameter]
        string $code,
    ): void;
}
