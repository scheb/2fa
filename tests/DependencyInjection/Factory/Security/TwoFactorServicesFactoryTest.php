<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\DependencyInjection\Factory\Security;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Scheb\TwoFactorBundle\DependencyInjection\Factory\Security\TwoFactorServicesFactory;
use Scheb\TwoFactorBundle\Security\TwoFactor\Csrf\NullCsrfTokenManager;
use Scheb\TwoFactorBundle\Tests\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\Argument\ServiceClosureArgument;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Csrf\DelegatingCsrfTokenManager;
use function class_exists;

class TwoFactorServicesFactoryTest extends TestCase
{
    private const string FIREWALL_NAME = 'firewallName';
    private const array DEFAULT_CONFIG = ['config' => 'value'];

    private const string AUTH_REQUIRED_HANDLER_ID = 'auth_required_handler_id';
    private const string TWO_FACTOR_FIREWALL_CONFIG_ID = 'firewall_config_id';

    private TwoFactorServicesFactory $servicesFactory;
    private ContainerBuilder $container;

    protected function setUp(): void
    {
        $this->servicesFactory = new TwoFactorServicesFactory();
        $this->container = new ContainerBuilder();
    }

    #[Test]
    public function createSuccessHandler_defaultHandler_createSuccessHandlerDefinition(): void
    {
        $returnValue = $this->servicesFactory->createSuccessHandler(
            $this->container,
            self::FIREWALL_NAME,
            self::DEFAULT_CONFIG,
            self::TWO_FACTOR_FIREWALL_CONFIG_ID,
        );

        $this->assertEquals('security.authentication.success_handler.two_factor.firewallName', $returnValue);
        $this->assertTrue($this->container->hasDefinition('security.authentication.success_handler.two_factor.firewallName'));
        $definition = $this->container->getDefinition('security.authentication.success_handler.two_factor.firewallName');
        $this->assertEquals(new Reference(self::TWO_FACTOR_FIREWALL_CONFIG_ID), $definition->getArgument(1));
    }

    #[Test]
    public function createSuccessHandler_customSuccessHandler_useCustomSuccessHandlerDefinition(): void
    {
        $returnValue = $this->servicesFactory->createSuccessHandler(
            $this->container,
            self::FIREWALL_NAME,
            ['success_handler' => 'my_success_handler'],
            self::TWO_FACTOR_FIREWALL_CONFIG_ID,
        );

        $this->assertEquals('my_success_handler', $returnValue);
        $this->assertFalse($this->container->hasDefinition('security.authentication.success_handler.two_factor.firewallName'));
    }

    #[Test]
    public function createFailureHandler_defaultHandler_createFailureHandlerDefinition(): void
    {
        $returnValue = $this->servicesFactory->createFailureHandler(
            $this->container,
            self::FIREWALL_NAME,
            self::DEFAULT_CONFIG,
            self::TWO_FACTOR_FIREWALL_CONFIG_ID,
        );

        $this->assertEquals('security.authentication.failure_handler.two_factor.firewallName', $returnValue);
        $this->assertTrue($this->container->hasDefinition('security.authentication.failure_handler.two_factor.firewallName'));
        $definition = $this->container->getDefinition('security.authentication.failure_handler.two_factor.firewallName');
        $this->assertEquals(new Reference(self::TWO_FACTOR_FIREWALL_CONFIG_ID), $definition->getArgument(1));
    }

    #[Test]
    public function createFailureHandler_customFailureHandler_useCustomFailureHandlerDefinition(): void
    {
        $returnValue = $this->servicesFactory->createFailureHandler(
            $this->container,
            self::FIREWALL_NAME,
            ['failure_handler' => 'my_failure_handler'],
            self::TWO_FACTOR_FIREWALL_CONFIG_ID,
        );

        $this->assertEquals('my_failure_handler', $returnValue);
        $this->assertFalse($this->container->hasDefinition('security.authentication.failure_handler.two_factor.firewallName'));
    }

    #[Test]
    public function createAuthenticationRequiredHandler_defaultHandler_createAuthenticationRequiredHandlerDefinition(): void
    {
        $returnValue = $this->servicesFactory->createAuthenticationRequiredHandler(
            $this->container,
            self::FIREWALL_NAME,
            self::DEFAULT_CONFIG,
            self::TWO_FACTOR_FIREWALL_CONFIG_ID,
        );

        $this->assertEquals('security.authentication.authentication_required_handler.two_factor.firewallName', $returnValue);
        $this->assertTrue($this->container->hasDefinition('security.authentication.authentication_required_handler.two_factor.firewallName'));
        $definition = $this->container->getDefinition('security.authentication.authentication_required_handler.two_factor.firewallName');
        $this->assertEquals(new Reference(self::TWO_FACTOR_FIREWALL_CONFIG_ID), $definition->getArgument(1));
    }

    #[Test]
    public function createAuthenticationRequiredHandler_customAuthenticationRequired_useCustomAuthenticationRequiredHandlerDefinition(): void
    {
        $returnValue = $this->servicesFactory->createAuthenticationRequiredHandler(
            $this->container,
            self::FIREWALL_NAME,
            ['authentication_required_handler' => 'my_authentication_required_handler'],
            self::TWO_FACTOR_FIREWALL_CONFIG_ID,
        );

        $this->assertEquals('my_authentication_required_handler', $returnValue);
        $this->assertFalse($this->container->hasDefinition('security.authentication.authentication_required_handler.two_factor.firewallName'));
    }

    #[Test]
    public function getCsrfTokenManagerId_csrfOptionNotSet_useNullCsrfManager(): void
    {
        $returnValue = $this->servicesFactory->getCsrfTokenManagerId([]);
        $this->assertEquals('scheb_two_factor.null_csrf_token_manager', $returnValue);
    }

    #[Test]
    public function getCsrfTokenManagerId_csrfDisabled_useNullCsrfManager(): void
    {
        $returnValue = $this->servicesFactory->getCsrfTokenManagerId(['enable_csrf' => false]);
        $this->assertEquals('scheb_two_factor.null_csrf_token_manager', $returnValue);
    }

    #[Test]
    public function getCsrfTokenManagerId_csrfEnabled_useCsrfManagerAlias(): void
    {
        $returnValue = $this->servicesFactory->getCsrfTokenManagerId(['enable_csrf' => true]);
        $this->assertEquals('scheb_two_factor.csrf_token_manager', $returnValue);
    }

    #[Test]
    public function getCsrfTokenManagerId_customCsrfManagerConfigured_useCustomCsrfManager(): void
    {
        $returnValue = $this->servicesFactory->getCsrfTokenManagerId(['enable_csrf' => true, 'csrf_token_manager' => 'custom_csrf_manager_id']);
        $this->assertEquals('custom_csrf_manager_id', $returnValue);
    }

    #[Test]
    public function createCsrfTokenManager_noLocatorDefinition_doNothing(): void
    {
        $this->servicesFactory->createCsrfTokenManager(
            $this->container,
            self::FIREWALL_NAME,
            ['enable_csrf' => true, 'csrf_token_manager' => 'custom_csrf_manager_id'],
        );

        $this->assertFalse($this->container->hasDefinition('security.csrf_token_manager_locator'));
    }

    #[Test]
    public function createCsrfTokenManager_csrfDisabled_notRegisterInLocator(): void
    {
        $this->container->register('security.csrf_token_manager_locator', ServiceLocator::class)->setArguments([[]]);

        $this->servicesFactory->createCsrfTokenManager(
            $this->container,
            self::FIREWALL_NAME,
            ['enable_csrf' => false, 'csrf_token_manager' => 'custom_csrf_manager_id'],
        );

        $this->assertSame([], $this->container->getDefinition('security.csrf_token_manager_locator')->getArgument(0));
    }

    #[Test]
    #[DataProvider('provideDefaultCsrfTokenManagers')]
    public function createCsrfTokenManager_defaultCsrfManager_notRegisterInLocator(string $csrfTokenManagerId): void
    {
        $this->container->register('security.csrf_token_manager_locator', ServiceLocator::class)->setArguments([[]]);

        $this->servicesFactory->createCsrfTokenManager(
            $this->container,
            self::FIREWALL_NAME,
            ['enable_csrf' => true, 'csrf_token_manager' => $csrfTokenManagerId],
        );

        $this->assertSame([], $this->container->getDefinition('security.csrf_token_manager_locator')->getArgument(0));
    }

    /**
     * @return array<array<string>>
     */
    public static function provideDefaultCsrfTokenManagers(): array
    {
        return [
            ['scheb_two_factor.csrf_token_manager'],
            ['security.csrf.token_manager'],
        ];
    }

    #[Test]
    public function createCsrfTokenManager_customCsrfManagerConfigured_registerInLocatorForTokenId(): void
    {
        $this->container->register('security.csrf_token_manager_locator', ServiceLocator::class)->setArguments([[]]);

        $this->servicesFactory->createCsrfTokenManager(
            $this->container,
            self::FIREWALL_NAME,
            ['enable_csrf' => true, 'csrf_token_id' => 'custom_token_id', 'csrf_token_manager' => 'custom_csrf_manager_id'],
        );

        $tokenManagers = $this->container->getDefinition('security.csrf_token_manager_locator')->getArgument(0);
        $this->assertArrayHasKey('custom_token_id', $tokenManagers);
        $this->assertEquals(new ServiceClosureArgument(new Reference('custom_csrf_manager_id')), $tokenManagers['custom_token_id']);
    }

    #[Test]
    public function createCsrfTokenManager_customCsrfManagerConfigured_customCsrfManagerValidatesTokenId(): void
    {
        if (!class_exists(DelegatingCsrfTokenManager::class)) {
            $this->markTestSkipped('Requires the DelegatingCsrfTokenManager of Symfony 8.2');
        }

        $customCsrfTokenManager = $this->createMock(CsrfTokenManagerInterface::class);
        $customCsrfTokenManager
            ->expects($this->once())
            ->method('isTokenValid')
            ->willReturn(false);

        // Symfony's CSRF token manager accepts the token, the configured one does not
        $this->container->register('security.csrf.token_manager', NullCsrfTokenManager::class)->setPublic(true);
        $this->container->register('security.csrf_token_manager_locator', ServiceLocator::class)->setArguments([[]]);
        $this->container->register('security.delegating_csrf_token_manager', DelegatingCsrfTokenManager::class)
            ->setDecoratedService('security.csrf.token_manager')
            ->setArguments([
                new Reference('.inner'),
                new Reference('security.csrf_token_manager_locator'),
            ]);
        $this->container->register('custom_csrf_manager_id', CsrfTokenManagerInterface::class)->setSynthetic(true)->setPublic(true);

        $this->servicesFactory->createCsrfTokenManager(
            $this->container,
            self::FIREWALL_NAME,
            ['enable_csrf' => true, 'csrf_token_manager' => 'custom_csrf_manager_id'],
        );
        $this->container->compile();
        $this->container->set('custom_csrf_manager_id', $customCsrfTokenManager);

        $csrfTokenManager = $this->container->get('security.csrf.token_manager');
        $this->assertInstanceOf(DelegatingCsrfTokenManager::class, $csrfTokenManager);
        $this->assertFalse($csrfTokenManager->isTokenValid(new CsrfToken('two_factor', 'value')));
        $this->assertTrue($csrfTokenManager->isTokenValid(new CsrfToken('other', 'value')));
    }

    #[Test]
    public function createCsrfTokenManager_sameCsrfManagerForSameTokenId_registerInLocator(): void
    {
        $this->container->register('security.csrf_token_manager_locator', ServiceLocator::class)->setArguments([[]]);

        $config = ['enable_csrf' => true, 'csrf_token_manager' => 'custom_csrf_manager_id'];
        $this->servicesFactory->createCsrfTokenManager($this->container, self::FIREWALL_NAME, $config);
        $this->servicesFactory->createCsrfTokenManager($this->container, 'otherFirewallName', $config);

        $tokenManagers = $this->container->getDefinition('security.csrf_token_manager_locator')->getArgument(0);
        $this->assertCount(1, $tokenManagers);
        $this->assertArrayHasKey('two_factor', $tokenManagers);
    }

    #[Test]
    public function createCsrfTokenManager_differentCsrfManagerForSameTokenId_throwInvalidConfigurationException(): void
    {
        $this->container->register('security.csrf_token_manager_locator', ServiceLocator::class)->setArguments([[]]);

        $this->servicesFactory->createCsrfTokenManager(
            $this->container,
            self::FIREWALL_NAME,
            ['enable_csrf' => true, 'csrf_token_manager' => 'custom_csrf_manager_id'],
        );

        $this->expectException(InvalidConfigurationException::class);
        $this->servicesFactory->createCsrfTokenManager(
            $this->container,
            'otherFirewallName',
            ['enable_csrf' => true, 'csrf_token_manager' => 'other_csrf_manager_id'],
        );
    }

    #[Test]
    public function createTwoFactorFirewallConfig_configGiven_createFirewallConfigDefinition(): void
    {
        $returnValue = $this->servicesFactory->createTwoFactorFirewallConfig(
            $this->container,
            self::FIREWALL_NAME,
            self::DEFAULT_CONFIG,
        );

        $this->assertEquals('security.firewall_config.two_factor.firewallName', $returnValue);
        $this->assertTrue($this->container->hasDefinition('security.firewall_config.two_factor.firewallName'));

        $definition = $this->container->getDefinition('security.firewall_config.two_factor.firewallName');
        $this->assertEquals(self::DEFAULT_CONFIG, $definition->getArgument(0));

        $this->assertTrue($definition->hasTag('scheb_two_factor.firewall_config'));
        $tag = $definition->getTag('scheb_two_factor.firewall_config');
        $this->assertEquals(['firewall' => self::FIREWALL_NAME], $tag[0]);
    }

    #[Test]
    public function createProviderPreparationListener_withSettings_createProviderPreparationListenerDefinition(): void
    {
        $this->servicesFactory->createProviderPreparationListener(
            $this->container,
            self::FIREWALL_NAME,
            [
                'prepare_on_login' => true,
                'prepare_on_access_denied' => false,
            ],
        );

        $this->assertTrue($this->container->hasDefinition('security.authentication.provider_preparation_listener.two_factor.firewallName'));
        $definition = $this->container->getDefinition('security.authentication.provider_preparation_listener.two_factor.firewallName');
        $this->assertEquals(self::FIREWALL_NAME, $definition->getArgument(3));
        $this->assertTrue($definition->getArgument(4));
        $this->assertFalse($definition->getArgument(5));
        $tag = $definition->getTag('kernel.event_subscriber');
        $this->assertCount(1, $tag, 'Must have the "kernel.event_subscriber" tag assigned');
    }

    #[Test]
    public function create_createForFirewall_createExceptionListener(): void
    {
        $this->servicesFactory->createKernelExceptionListener(
            $this->container,
            self::FIREWALL_NAME,
            self::AUTH_REQUIRED_HANDLER_ID,
        );

        $this->assertTrue($this->container->hasDefinition('security.authentication.kernel_exception_listener.two_factor.firewallName'));
        $definition = $this->container->getDefinition('security.authentication.kernel_exception_listener.two_factor.firewallName');
        $this->assertEquals(self::FIREWALL_NAME, $definition->getArgument(0));
        $this->assertEquals(new Reference(self::AUTH_REQUIRED_HANDLER_ID), $definition->getArgument(2));
    }

    #[Test]
    public function create_createForFirewall_createAccessListener(): void
    {
        $this->servicesFactory->createAccessListener(
            $this->container,
            self::FIREWALL_NAME,
            self::TWO_FACTOR_FIREWALL_CONFIG_ID,
        );

        $this->assertTrue($this->container->hasDefinition('security.authentication.access_listener.two_factor.firewallName'));
        $definition = $this->container->getDefinition('security.authentication.access_listener.two_factor.firewallName');
        $this->assertEquals(new Reference(self::TWO_FACTOR_FIREWALL_CONFIG_ID), $definition->getArgument(0));
    }

    #[Test]
    public function create_createForFirewall_createFormListener(): void
    {
        $this->servicesFactory->createFormListener(
            $this->container,
            self::FIREWALL_NAME,
            self::TWO_FACTOR_FIREWALL_CONFIG_ID,
        );

        $this->assertTrue($this->container->hasDefinition('security.authentication.form_listener.two_factor.firewallName'));
        $definition = $this->container->getDefinition('security.authentication.form_listener.two_factor.firewallName');
        $this->assertEquals(new Reference(self::TWO_FACTOR_FIREWALL_CONFIG_ID), $definition->getArgument(0));
        $tag = $definition->getTag('kernel.event_subscriber');
        $this->assertCount(1, $tag, 'Must have the "kernel.event_subscriber" tag assigned');
    }
}
