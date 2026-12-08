<?php

declare(strict_types=1);

namespace App\Tests;

class TwoFactorProvidersTest extends TestCase
{
    public function testProviderEmail(): void
    {
        $this->setIndividual2faProvidersEnabled(true, false, false);
        $pageAfterLogin = $this->performLogin();
        $this->assert2faIsRequired($pageAfterLogin);

        $code = $this->getEmailCode();
        $this->submit2faCode($pageAfterLogin, $code);

        $this->assertUserIsFullyAuthenticated();
    }

    public function testProviderEmailCodeCannotBeUsedTwice(): void
    {
        $this->setIndividual2faProvidersEnabled(true, false, false);

        // A first session, which stays in the 2fa process
        $pendingSessionPage = $this->performLogin();
        $this->assert2faIsRequired($pendingSessionPage);
        $pendingSessionCookies = $this->client->getCookieJar()->all();

        // A second session, which completes 2fa with the code it was sent
        $this->client->getCookieJar()->clear();
        $pageAfterLogin = $this->performLogin();
        $code = $this->getEmailCode();
        $this->submit2faCode($pageAfterLogin, $code);
        $this->assertUserIsFullyAuthenticated();

        // The code was used, it must not complete the first session
        $this->client->getCookieJar()->clear();
        foreach ($pendingSessionCookies as $cookie) {
            $this->client->getCookieJar()->set($cookie);
        }

        $page = $this->submit2faCode($this->navigateTo2faForm(), $code);
        $this->assert2faIsRequired($page);
        $this->assertInvalidCodeErrorMessage($page);
    }

    public function testProviderGoogleAuthenticator(): void
    {
        $this->setIndividual2faProvidersEnabled(false, true, false);
        $pageAfterLogin = $this->performLogin();
        $this->assert2faIsRequired($pageAfterLogin);

        $code = $this->getGoogleAuthenticatorCode();
        $this->submit2faCode($pageAfterLogin, $code);

        $this->assertUserIsFullyAuthenticated();
    }

    public function testProviderTotp(): void
    {
        $this->setIndividual2faProvidersEnabled(false, false, true);
        $pageAfterLogin = $this->performLogin();
        $this->assert2faIsRequired($pageAfterLogin);

        $code = $this->getTotpCode();
        $this->submit2faCode($pageAfterLogin, $code);

        $this->assertUserIsFullyAuthenticated();
    }

    public function testProviderPreparedOnLogin(): void
    {
        $this->setIndividual2faProvidersEnabled(true, false, false);
        $this->followRedirects(false); // Assert logs from the last request

        $this->performLogin();

        $this->assertLoggerHasInfo('Two-factor provider "email" prepared');
    }

    public function testProviderPreparedOnAccessDenied(): void
    {
        $this->setIndividual2faProvidersEnabled(true, false, false);
        $this->followRedirects(false); // Assert logs from the last request

        $this->performLogin();
        $this->navigateToSecuredPath();

        // Tried to prepare on that request (but was already prepared before)
        $this->assertLoggerHasInfo('Two-factor provider "email" was already prepared');
    }

    public function testProviderPreparedOn2faForm(): void
    {
        $this->setIndividual2faProvidersEnabled(true, false, false);
        $this->followRedirects(false); // Assert logs from the last request

        $this->performLogin();
        $this->navigateTo2faForm();

        // Tried to prepare on that request (but was already prepared before)
        $this->assertLoggerHasInfo('Two-factor provider "email" was already prepared');
    }
}
