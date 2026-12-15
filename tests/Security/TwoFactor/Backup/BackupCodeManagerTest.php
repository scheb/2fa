<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\TwoFactor\Backup;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use RuntimeException;
use Scheb\TwoFactorBundle\Model\BackupCodeInterface;
use Scheb\TwoFactorBundle\Model\PersisterInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Backup\BackupCodeManager;
use Scheb\TwoFactorBundle\Tests\TestCase;
use stdClass;
use Symfony\Component\Security\Core\User\UserInterface;

class BackupCodeManagerTest extends TestCase
{
    private MockObject|PersisterInterface $persister;
    private BackupCodeManager $backupCodeManager;

    protected function setUp(): void
    {
        $this->persister = $this->createMock(PersisterInterface::class);
        $this->backupCodeManager = new BackupCodeManager($this->persister);
    }

    private function createUserWithBackupCodeInterface(): MockObject|BackupCodeInterface
    {
        return $this->createMock(BackupCodeInterface::class);
    }

    #[Test]
    public function isBackupCode_userNotImplementsInterface_returnFalse(): void
    {
        $user = new stdClass();
        $returnValue = $this->backupCodeManager->isBackupCode($user, 'c0de');
        $this->assertFalse($returnValue);
    }

    #[Test]
    #[DataProvider('provideCheckCodeResults')]
    public function isBackupCode_userAndCodeGiven_returnValidationResultFromUser(bool $result): void
    {
        $user = $this->createUserWithBackupCodeInterface();
        $user
            ->expects($this->any())
            ->method('isBackupCode')
            ->with('c0de')
            ->willReturn($result);

        $returnValue = $this->backupCodeManager->isBackupCode($user, 'c0de');
        $this->assertEquals($result, $returnValue);
    }

    /**
     * @return array<array<bool>>
     */
    public static function provideCheckCodeResults(): array
    {
        return [
            [true],
            [false],
        ];
    }

    #[Test]
    public function invalidateBackupCode_interfaceNotImplemented_doNothing(): void
    {
        $user = $this->createMock(UserInterface::class);
        $user
            ->expects($this->never())
            ->method($this->anything());

        $this->persister
            ->expects($this->never())
            ->method($this->anything());

        $this->backupCodeManager->invalidateBackupCode($user, 'c0de');
    }

    #[Test]
    public function invalidateBackupCode_userAndCodeGiven_invalidateCodeOnUser(): void
    {
        $user = $this->createUserWithBackupCodeInterface();
        $user
            ->expects($this->once())
            ->method('invalidateBackupCode')
            ->with('c0de');

        $this->persister
            ->expects($this->once())
            ->method('persist')
            ->with($user);

        $this->backupCodeManager->invalidateBackupCode($user, 'c0de');
    }

    #[Test]
    public function invalidateBackupCode_persisterThrowsException_codeNotInStackTrace(): void
    {
        $user = $this->createUserWithBackupCodeInterface();
        $this->persister
            ->expects($this->any())
            ->method('persist')
            ->willReturnCallback(static function (): never {
                // Created within the call, to have the stack trace of an exception from the persister
                throw new RuntimeException('User cannot be persisted');
            });

        // The backup code is still valid, when its invalidation could not be persisted
        $this->assertNotInStackTraceOfException(
            'c0de',
            fn () => $this->backupCodeManager->invalidateBackupCode($user, 'c0de'),
        );
    }
}
