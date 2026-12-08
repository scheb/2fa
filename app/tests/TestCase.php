<?php

declare(strict_types=1);

namespace App\Tests;

use App\Entity\User;
use Doctrine\ORM\EntityManager;
use Monolog\Handler\TestHandler;
use Override;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorToken;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google\GoogleTotpFactory;
use Scheb\TwoFactorBundle\Security\TwoFactor\Trusted\TrustedDeviceTokenEncoder;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\BrowserKit\Cookie;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use function exec;
use function time;

abstract class TestCase extends WebTestCase
{
    private const SQLITE_DATA_FILE = __DIR__.'/../data/data.db';
    private const DEFAULT_IP_ADDRESS = '127.0.0.1';
    private const WHITELISTED_IP_ADDRESS = '127.0.0.2';
    private const USER_NAME = 'user1';
    private const USER_PASSWORD = 'test';
    private const FIREWALL_NAME = 'main';
    private const BACKUP_CODE = '111';
    private const TRUSTED_DEVICE_COOKIE_NAME = 'trusted_device';
    private const REMEMBER_ME_COOKIE_NAME = 'REMEMBERME';

    protected KernelBrowser $client;

    // //////////////////// CONFIGURATION

    protected function setUp(): void
    {
        parent::setUp();

        $this->resetSqliteDatabase();

        $this->client = static::createClient();
        $this->client->setServerParameter('REMOTE_ADDR', self::DEFAULT_IP_ADDRESS);
        $this->followRedirects(true);

        // Workaround for Symfony >= 5.3 to retrieve the security token after request
        self::getContainer()->get('security.token_storage')->disableUsageTracking();
    }

    #[Override]
    protected function tearDown(): void
    {
        parent::tearDown();
        $this->resetSqliteDatabase();
    }

    protected function followRedirects(bool $followRedirects): void
    {
        $this->client->followRedirects($followRedirects);
    }

    protected function configureWhitelistedIpAddress(): void
    {
        $this->client->setServerParameter('REMOTE_ADDR', self::WHITELISTED_IP_ADDRESS);
    }

    protected function setAll2faProvidersEnabled(bool $enabled): void
    {
        $this->setIndividual2faProvidersEnabled($enabled, $enabled, $enabled);
    }

    protected function setIndividual2faProvidersEnabled(bool $emailEnabled, bool $googleAuthenticatorEnabled, bool $totpEnabled): void
    {
        $em = $this->getEntityManager();
        $user = $this->getTestUser($em);

        $user->setEmailAuthEnabled($emailEnabled);
        $user->setGoogleAuthenticatorEnabled($googleAuthenticatorEnabled);
        $user->setTotpAuthenticationEnabled($totpEnabled);

        $em->persist($user);
        $em->flush();
    }

    protected function addTrustedDeviceCookie(): void
    {
        /** @var TrustedDeviceTokenEncoder $tokenEncoder */
        $tokenEncoder = self::getContainer()->get('scheb_two_factor.trusted_token_encoder');
        $token = $tokenEncoder->generateToken(self::USER_NAME, self::FIREWALL_NAME, User::TRUSTED_TOKEN_VERSION);

        $this->client->getCookieJar()->set(new Cookie(
            self::TRUSTED_DEVICE_COOKIE_NAME,
            $token->serialize()
        ));
    }

    protected function getEmailCode(): string
    {
        return $this->getTestUser($this->getEntityManager())->getEmailAuthCode() ?? '';
    }

    protected function getGoogleAuthenticatorCode(): string
    {
        $user = $this->getTestUser($this->getEntityManager());

        /** @var GoogleTotpFactory $totpFactory */
        $totpFactory = self::getContainer()->get('scheb_two_factor.security.google_totp_factory');
        $totp = $totpFactory->createTotpForUser($user);

        return $totp->at(time());
    }

    protected function getTotpCode(): string
    {
        $user = $this->getTestUser($this->getEntityManager());

        /** @var GoogleTotpFactory $totpFactory */
        $totpFactory = self::getContainer()->get('scheb_two_factor.security.totp_factory');
        $totp = $totpFactory->createTotpForUser($user);

        return $totp->at(time());
    }

    protected function getBackupCode(): string
    {
        return self::BACKUP_CODE;
    }

    private function resetSqliteDatabase(): void
    {
        exec('git checkout '.self::SQLITE_DATA_FILE.' -q');
    }

    private function getEntityManager(): EntityManager
    {
        return self::getContainer()->get('doctrine')->getManager();
    }

    private function getTestUser(EntityManager $em): User
    {
        $repository = $em->getRepository(User::class);
        /** @var User $user */
        $user = $repository->findOneBy(['username' => self::USER_NAME]);

        return $user;
    }

    // //////////////////// ACTIONS

    protected function performLogin(bool $rememberMe = false): Crawler
    {
        $loginPage = $this->client->request('GET', '/login');
        $this->assertResponseStatusCode(200);

        $loginForm = $loginPage->selectButton('submit-button')->form();
        $loginForm['_username'] = self::USER_NAME;
        $loginForm['_password'] = self::USER_PASSWORD;
        if ($rememberMe) {
            $loginForm['_remember_me'] = 'on';
        }

        return $this->client->submit($loginForm);
    }

    protected function perform2fa(Crawler $currentPage, bool $trustedDevice = false): Crawler
    {
        $i = 0;
        while ($currentPage->filter('input#_auth_code')->count() > 0) {
            if (++$i > 10) {
                // Make sure we're not running into an endless loop
                $this->fail('Did not pass 2fa after 10 tries with backup code, something is wrong');
            }

            $currentPage = $this->submit2faCode($currentPage, self::BACKUP_CODE, $trustedDevice);
        }

        return $currentPage;
    }

    protected function submit2faCode(Crawler $currentPage, string $code, bool $trustedDevice = false, ?string $csrfToken = null): Crawler
    {
        $twoFactorForm = $currentPage->filter('input#_auth_code')->ancestors()->filter('form')->form();
        $twoFactorForm['_auth_code'] = $code;
        if ($trustedDevice && $currentPage->filter('input#_trusted')->count() > 0) {
            $twoFactorForm['_trusted'] = 'on';
        }
        if (null !== $csrfToken) {
            $twoFactorForm['_csrf_token'] = $csrfToken;
        }

        return $this->client->submit($twoFactorForm);
    }

    protected function performLogout(): Crawler
    {
        return $this->client->request('GET', '/logout');
    }

    protected function navigateToSecuredPath(): Crawler
    {
        return $this->client->request('GET', '/members');
    }

    protected function navigateToPathWithoutAnyAccessControl(): Crawler
    {
        return $this->client->request('GET', '/');
    }

    protected function navigateToCacheablePathWithoutAnyAccessControl(): Crawler
    {
        return $this->client->request('GET', '/cacheable');
    }

    protected function navigateToPathWithAnonymousAccessControl()
    {
        return $this->client->request('GET', '/alwaysAccessible');
    }

    protected function navigateToRouteWith2faInProgressAccessControl()
    {
        return $this->client->request('GET', '/2fa/inProgress');
    }

    protected function navigateToPathWithAuthenticatedAccessControl(): Crawler
    {
        return $this->client->request('GET', '/authenticated');
    }

    protected function navigateToPathWithAuthenticatedExpressionAccessControl(): Crawler
    {
        return $this->client->request('GET', '/authenticatedExpression');
    }

    protected function navigateTo2faForm(): Crawler
    {
        return $this->client->request('GET', '/2fa');
    }

    protected function navigateToValidatorsForm(): Crawler
    {
        return $this->client->request('GET', '/members/validators');
    }

    // //////////////////// ASSERTS

    protected function assertLoggerHasInfo(string $message): void
    {
        $logHandler = null;
        foreach (self::getContainer()->get('logger')->getHandlers() as $handler) {
            if ($handler instanceof TestHandler) {
                $logHandler = $handler;
                break;
            }
        }

        if (null === $logHandler) {
            $this->fail('Cannot assert logs, no TestHandler available');
        }

        $this->assertTrue($logHandler->hasInfoThatContains($message));
    }

    protected function assert2faIsRequired(Crawler $page): void
    {
        $this->assertTrue(
            $page->filter('input#_auth_code')->count() > 0,
            'The page must be the 2fa form page'
        );

        $this->assertInstanceOf(
            TwoFactorToken::class,
            $this->getSecurityToken(),
            'The token has to be a TwoFactorToken'
        );
    }

    protected function assertUserIsFullyAuthenticated(): void
    {
        $this->assertInstanceOf(
            UsernamePasswordToken::class,
            $this->getSecurityToken(),
            'The token has to be a UsernamePasswordToken'
        );
    }

    protected function assertNotAuthenticated(): void
    {
        $token = $this->getSecurityToken();
        $this->assertNull($token, 'The token has to be null');
    }

    protected function assertIsAlwaysAccessiblePage(Crawler $page): void
    {
        $this->assertResponseStatusCode(200);
        $this->assertStringContainsString(
            'This page is accessible for any user any time',
            $page->html(),
            'The page shown must be the "always accessible" page'
        );
    }

    protected function assertIsAuthenticatedPage(Crawler $page): void
    {
        $this->assertResponseStatusCode(200);
        $this->assertStringContainsString(
            'This page is accessible for authenticated users only',
            $page->html(),
            'The page shown must be the "authenticated" page'
        );
    }

    protected function assertIsAuthenticatedExpressionPage(Crawler $page): void
    {
        $this->assertResponseStatusCode(200);
        $this->assertStringContainsString(
            'This page is accessible for authenticated users only via expression',
            $page->html(),
            'The page shown must be the "authenticated expression" page'
        );
    }

    protected function assertIsLoginPage(Crawler $page)
    {
        $this->assertResponseStatusCode(200);
        $this->assertStringContainsString(
            'Please authenticate to get access',
            $page->html(),
            'The page shown must be the login page'
        );
    }

    protected function assertIs2faInProgressPage(Crawler $page)
    {
        $this->assertResponseStatusCode(200);
        $this->assertStringContainsString(
            'This page is accessible during 2fa',
            $page->html(),
            'The page shown must "2fa in progress" page'
        );
    }

    protected function assertCsrfError(Crawler $page): void
    {
        $this->assertResponseStatusCode(200);
        $this->assertStringContainsString(
            'Invalid CSRF token.',
            $page->html(),
            'The page shown must "Invalid CSRF token" message'
        );
    }

    protected function assertIsCacheablePage(Crawler $page): void
    {
        $this->assertResponseStatusCode(200);
        $this->assertStringContainsString(
            'This page is the same for any user',
            $page->html(),
            'The page shown must be the "cacheable" page'
        );
    }

    protected function assertResponseIsPubliclyCacheable(): void
    {
        $this->assertSame('max-age=3600, public', $this->client->getResponse()->headers->get('Cache-Control'));
    }

    protected function assertResponseIs403Forbidden()
    {
        $this->assertResponseStatusCode(403);
    }

    protected function assertInvalidCodeErrorMessage(Crawler $page): void
    {
        $this->assertStringContainsString('The verification code is not valid', $page->html());
    }

    protected function assertHasRememberMeCookieSet(): void
    {
        $this->assertNotNull($this->client->getCookieJar()->get(self::REMEMBER_ME_COOKIE_NAME), 'Remember-me cookie must be set');
    }

    protected function assertNotHasRememberMeCookieSet(): void
    {
        $this->assertNull($this->client->getCookieJar()->get(self::REMEMBER_ME_COOKIE_NAME), 'Remember-me cookie must NOT be set');
    }

    protected function assertHasTrustedDeviceCookieSet(): void
    {
        $this->assertNotNull($this->client->getCookieJar()->get(self::TRUSTED_DEVICE_COOKIE_NAME), 'Trusted device cookie must be set');
    }

    protected function assertResponseStatusCode(int $code): void
    {
        $this->assertEquals(
            $code,
            $this->client->getResponse()->getStatusCode(),
            'The client must respond with HTTP status '.$code
        );
    }

    private function getSecurityToken(): ?TokenInterface
    {
        // Workaround for Symfony >= 5.3 to retrieve the security token after request
        self::getContainer()->get('security.token_storage')->disableUsageTracking();

        return self::getContainer()->get('security.token_storage')->getToken();
    }
}
