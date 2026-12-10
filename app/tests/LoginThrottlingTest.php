<?php

declare(strict_types=1);

namespace App\Tests;

use Override;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\DomCrawler\Crawler;

class LoginThrottlingTest extends TestCase
{
    #[Override]
    protected static function createClient(array $options = [], array $server = []): KernelBrowser
    {
        return parent::createClient(['environment' => 'test_throttling', ...$options], $server);
    }

    #[Override]
    protected function setUp(): void
    {
        parent::setUp();

        self::getContainer()->get('cache.rate_limiter')->clear();
    }

    public function test2faCodeGuessingLockedOutAfterMaxAttempts(): void
    {
        $this->setAll2faProvidersEnabled(true);

        $page = $this->performLogin();
        $this->assert2faIsRequired($page);

        // max_attempts is 3 in app/config/packages/security.php
        for ($i = 0; $i < 3; ++$i) {
            $page = $this->submit2faCode($page, 'Invalid code');
            $this->assert2faIsRequired($page);
            $this->assertInvalidCodeErrorMessage($page);
        }

        // 4th attempt must be throttled
        $page = $this->submit2faCode($page, 'Invalid code');
        $this->assert2faIsRequired($page);
        $this->assertTooManyLoginAttemptsErrorMessage($page);
    }

    public function test2faCodeGuessingLockedOutDespiteReLogin(): void
    {
        $this->setAll2faProvidersEnabled(true);

        // Login and submit 2 wrong 2FA codes
        $page = $this->performLogin();
        $this->assert2faIsRequired($page);

        for ($i = 0; $i < 2; ++$i) {
            $page = $this->submit2faCode($page, 'Invalid code');
            $this->assert2faIsRequired($page);
            $this->assertInvalidCodeErrorMessage($page);
        }

        // Re-login with valid password must NOT reset the 2FA throttling budget
        $this->client->getCookieJar()->clear();
        $page = $this->performLogin();
        $this->assert2faIsRequired($page);

        // 3rd wrong 2FA code (still within max_attempts: 3)
        $page = $this->submit2faCode($page, 'Invalid code');
        $this->assert2faIsRequired($page);
        $this->assertInvalidCodeErrorMessage($page);

        // 4th wrong 2FA code must be throttled
        $page = $this->submit2faCode($page, 'Invalid code');
        $this->assert2faIsRequired($page);
        $this->assertTooManyLoginAttemptsErrorMessage($page);
    }

    public function test2faCodeGuessingLockedOutDespiteCompletingAnotherProvider(): void
    {
        $this->setAll2faProvidersEnabled(true);

        $this->performLogin();

        // Switch to "google" provider and submit 2 wrong 2FA codes
        $page = $this->client->clickLink('google');
        $this->assert2faIsRequired($page);

        for ($i = 0; $i < 2; ++$i) {
            $page = $this->submit2faCode($page, 'Invalid code');
            $this->assert2faIsRequired($page);
            $this->assertInvalidCodeErrorMessage($page);
        }

        // Switch to "email" provider and complete it; this must NOT reset "google"'s throttling budget
        $page = $this->client->clickLink('email');
        $this->assert2faIsRequired($page);
        $page = $this->submit2faCode($page, $this->getEmailCode());
        $this->assert2faIsRequired($page);

        // 3rd wrong 2FA code on "google" (still within max_attempts: 3)
        $page = $this->submit2faCode($page, 'Invalid code');
        $this->assert2faIsRequired($page);
        $this->assertInvalidCodeErrorMessage($page);

        // 4th wrong 2FA code on "google" must be throttled
        $page = $this->submit2faCode($page, 'Invalid code');
        $this->assert2faIsRequired($page);
        $this->assertTooManyLoginAttemptsErrorMessage($page);
    }

    private function assertTooManyLoginAttemptsErrorMessage(Crawler $page): void
    {
        $this->assertStringContainsString('Too many failed login attempts', $page->html());
    }
}
