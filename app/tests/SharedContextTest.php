<?php

declare(strict_types=1);

namespace App\Tests;

class SharedContextTest extends TestCase
{
    public function testCheckPathOfOtherFirewallInSharedContextCannotCompleteTwoFactorLogin(): void
    {
        $this->setIndividual2faProvidersEnabled(true, false, true);

        // Start 2FA on the "main" firewall (multi_factor: true, email + totp enabled)
        $page = $this->performLogin();
        $this->assert2faIsRequired($page);

        // Submitting the email code to the "shop" firewall's check_path (which shares context "main"
        // and has multi_factor: false) must be rejected and redirect back to main's 2FA form.
        $emailCode = $this->getEmailCode();
        $page = $this->client->request('POST', '/shop/2fa_check', ['_auth_code' => $emailCode]);
        $this->assert2faIsRequired($page);

        // The user must still not be able to access the secured area on "main"
        $page = $this->navigateToSecuredPath();
        $this->assert2faIsRequired($page);

        // Completing 2FA on "main" itself still works
        $page = $this->submit2faCode($page, $emailCode);
        $this->assert2faIsRequired($page);
        $this->submit2faCode($page, $this->getTotpCode());
        $this->assertUserIsFullyAuthenticated();
    }
}
