<?php

declare(strict_types=1);

namespace App\Tests;

use Scheb\TwoFactorBundle\DependencyInjection\Factory\Security\TwoFactorFactory;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use function serialize;
use function time;
use function unserialize;

class TwoFactorTimeLimitTest extends TestCase
{
    public function testExpiredOnAuthFormRestoresPreviousTargetPath(): void
    {
        $this->setAll2faProvidersEnabled(true);

        $twoFactorPage = $this->performLogin();
        $this->assert2faIsRequired($twoFactorPage);

        // Set a pre-2FA target_path in the session (since form_login consumes it on first-factor POST)
        $session = $this->client->getRequest()->getSession();
        $session->set('_security.main.target_path', 'http://localhost/members');
        $session->save();

        $this->expireTwoFactorTokenInSession();

        // Visiting /2fa after the time limit expires must terminate the 2FA token and redirect to login
        // without overwriting main's target_path or leaking it to another firewall ("shop")
        $loginPageAfterExpiry = $this->navigateTo2faForm();
        $this->assertIsLoginPage($loginPageAfterExpiry);
        $this->assertNotAuthenticated();

        $sessionAfterExpiry = $this->client->getRequest()->getSession();
        $this->assertSame('http://localhost/members', $sessionAfterExpiry->get('_security.main.target_path'));
        $this->assertNull($sessionAfterExpiry->get('_security.shop.target_path'));
    }

    public function testExpiredOnAuthFormWithoutPreviousTargetPathRemovesTargetPath(): void
    {
        $this->setAll2faProvidersEnabled(true);

        $twoFactorPage = $this->performLogin();
        $this->assert2faIsRequired($twoFactorPage);

        // Ensure no previous target_path is present in the session
        $session = $this->client->getRequest()->getSession();
        $session->remove('_security.main.target_path');
        $session->save();

        $this->expireTwoFactorTokenInSession();

        $loginPageAfterExpiry = $this->navigateTo2faForm();
        $this->assertIsLoginPage($loginPageAfterExpiry);
        $this->assertNotAuthenticated();

        $sessionAfterExpiry = $this->client->getRequest()->getSession();
        $this->assertNull($sessionAfterExpiry->get('_security.main.target_path'));
        $this->assertNull($sessionAfterExpiry->get('_security.shop.target_path'));
    }

    public function testExpiredOnSecuredPathRedirectsToLoginAndReturnsAfterRelogin(): void
    {
        $this->setAll2faProvidersEnabled(true);

        $twoFactorPage = $this->performLogin();
        $this->assert2faIsRequired($twoFactorPage);

        // Ensure no previous target_path is present in the session
        $session = $this->client->getRequest()->getSession();
        $session->remove('_security.main.target_path');
        $session->save();

        $this->expireTwoFactorTokenInSession();

        $loginPageAfterExpiry = $this->navigateToSecuredPath();
        $this->assertIsLoginPage($loginPageAfterExpiry);
        $this->assertNotAuthenticated();
        $this->assertSame('http://localhost/members', $this->client->getRequest()->getSession()->get('_security.main.target_path'));
    }

    // Artificially expire the time limit
    private function expireTwoFactorTokenInSession(): void
    {
        $session = $this->client->getRequest()->getSession();
        $serializedToken = $session->get('_security_main');
        $this->assertIsString($serializedToken);

        $token = unserialize($serializedToken);
        $this->assertInstanceOf(TwoFactorTokenInterface::class, $token);

        $token->setAttribute(
            TwoFactorTokenInterface::ATTRIBUTE_NAME_INITIATED_AT,
            time() - TwoFactorFactory::DEFAULT_TIME_LIMIT - 1,
        );

        $session->set('_security_main', serialize($token));
        $session->save();
    }
}
