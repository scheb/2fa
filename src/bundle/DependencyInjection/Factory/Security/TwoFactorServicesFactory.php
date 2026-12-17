<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\DependencyInjection\Factory\Security;

use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\Argument\ServiceClosureArgument;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use function in_array;
use function sprintf;

/**
 * @internal Helper class for TwoFactorFactory only
 *
 * @final
 */
class TwoFactorServicesFactory
{
    /**
     * @param array<string,mixed> $config
     */
    public function createSuccessHandler(ContainerBuilder $container, string $firewallName, array $config, string $twoFactorFirewallConfigId): string
    {
        if (isset($config['success_handler'])) {
            return $config['success_handler'];
        }

        $successHandlerId = TwoFactorFactory::SUCCESS_HANDLER_ID_PREFIX.$firewallName;
        $container
            ->setDefinition($successHandlerId, new ChildDefinition(TwoFactorFactory::SUCCESS_HANDLER_DEFINITION_ID))
            ->replaceArgument(1, new Reference($twoFactorFirewallConfigId));

        return $successHandlerId;
    }

    /**
     * @param array<string,mixed> $config
     */
    public function createFailureHandler(ContainerBuilder $container, string $firewallName, array $config, string $twoFactorFirewallConfigId): string
    {
        if (isset($config['failure_handler'])) {
            return $config['failure_handler'];
        }

        $failureHandlerId = TwoFactorFactory::FAILURE_HANDLER_ID_PREFIX.$firewallName;
        $container
            ->setDefinition($failureHandlerId, new ChildDefinition(TwoFactorFactory::FAILURE_HANDLER_DEFINITION_ID))
            ->replaceArgument(1, new Reference($twoFactorFirewallConfigId));

        return $failureHandlerId;
    }

    /**
     * @param array<string,mixed> $config
     */
    public function createAuthenticationRequiredHandler(ContainerBuilder $container, string $firewallName, array $config, string $twoFactorFirewallConfigId): string
    {
        if (isset($config['authentication_required_handler'])) {
            return $config['authentication_required_handler'];
        }

        $authenticationRequiredHandlerId = TwoFactorFactory::AUTHENTICATION_REQUIRED_HANDLER_ID_PREFIX.$firewallName;
        $container
            ->setDefinition($authenticationRequiredHandlerId, new ChildDefinition(TwoFactorFactory::AUTHENTICATION_REQUIRED_HANDLER_DEFINITION_ID))
            ->replaceArgument(1, new Reference($twoFactorFirewallConfigId));

        return $authenticationRequiredHandlerId;
    }

    /**
     * @param array<string,mixed> $config
     */
    public function getCsrfTokenManagerId(array $config): string
    {
        $csrfTokenManagerId = $config['csrf_token_manager'] ?? TwoFactorFactory::DEFAULT_CSRF_TOKEN_MANAGER;

        /** @psalm-suppress RiskyTruthyFalsyComparison */
        return $config['enable_csrf'] ?? false
            ? $csrfTokenManagerId
            : 'scheb_two_factor.null_csrf_token_manager';
    }

    /**
     * Symfony's CsrfProtectionListener and the "csrf_token()" Twig function only know Symfony's CSRF token manager.
     * To make them use the CSRF token manager configured on the firewall, register the firewall's CSRF token id in
     * Symfony 8.2+'s DelegatingCsrfTokenManager service locator.
     *
     * @param array<string,mixed> $config
     */
    public function createCsrfTokenManager(ContainerBuilder $container, string $firewallName, array $config): void
    {
        if (!$container->hasDefinition('security.csrf_token_manager_locator')) {
            // DelegatingCsrfTokenManager is only available in Symfony 8.2+
            return;
        }

        $csrfTokenManagerId = $this->getCsrfTokenManagerId($config);
        if (in_array($csrfTokenManagerId, [TwoFactorFactory::DEFAULT_CSRF_TOKEN_MANAGER, 'security.csrf.token_manager', 'scheb_two_factor.null_csrf_token_manager'], true)) {
            // Either CSRF protection is disabled or Symfony's CSRF token manager is used anyway
            return;
        }

        $csrfTokenId = $config['csrf_token_id'] ?? TwoFactorFactory::DEFAULT_CSRF_TOKEN_ID;
        $locator = $container->getDefinition('security.csrf_token_manager_locator');
        /** @var array<string, ServiceClosureArgument> $tokenManagers */
        $tokenManagers = $locator->getArgument(0);

        // A CSRF token id can only be handled by one CSRF token manager
        if (isset($tokenManagers[$csrfTokenId]) && $csrfTokenManagerId !== (string) $tokenManagers[$csrfTokenId]->getValues()[0]) {
            throw new InvalidConfigurationException(sprintf('The "two_factor" authenticator of firewall "%s" configures a "csrf_token_manager" for the CSRF token id "%s", but another firewall already configured a different one. Use a distinct "csrf_token_id" per firewall.', $firewallName, $csrfTokenId));
        }

        $locator->replaceArgument(0, $tokenManagers + [$csrfTokenId => new ServiceClosureArgument(new Reference($csrfTokenManagerId))]);
    }

    /**
     * @param array<string,mixed> $config
     */
    public function createTwoFactorFirewallConfig(ContainerBuilder $container, string $firewallName, array $config): string
    {
        $firewallConfigId = TwoFactorFactory::FIREWALL_CONFIG_ID_PREFIX.$firewallName;
        $container
            ->setDefinition($firewallConfigId, new ChildDefinition(TwoFactorFactory::FIREWALL_CONFIG_DEFINITION_ID))
            ->replaceArgument(0, $config)
            ->replaceArgument(1, $firewallName)
            // The SecurityFactory doesn't have access to the service definitions of the bundle. Therefore we tag the
            // definition so we can find it in a compiler pass and add to the the TwoFactorFirewallContext service.
            ->addTag('scheb_two_factor.firewall_config', ['firewall' => $firewallName]);

        return $firewallConfigId;
    }

    /**
     * @param array<string,mixed> $config
     */
    public function createProviderPreparationListener(ContainerBuilder $container, string $firewallName, array $config): void
    {
        $firewallConfigId = TwoFactorFactory::PROVIDER_PREPARATION_LISTENER_ID_PREFIX.$firewallName;
        $container
            ->setDefinition($firewallConfigId, new ChildDefinition(TwoFactorFactory::PROVIDER_PREPARATION_LISTENER_DEFINITION_ID))
            ->replaceArgument(3, $firewallName)
            ->replaceArgument(4, $config['prepare_on_login'] ?? TwoFactorFactory::DEFAULT_PREPARE_ON_LOGIN)
            ->replaceArgument(5, $config['prepare_on_access_denied'] ?? TwoFactorFactory::DEFAULT_PREPARE_ON_ACCESS_DENIED)
            ->addTag('kernel.event_subscriber')
            ->addTag('kernel.reset', ['method' => 'reset']);
    }

    public function createKernelExceptionListener(ContainerBuilder $container, string $firewallName, string $authRequiredHandlerId): void
    {
        $firewallConfigId = TwoFactorFactory::KERNEL_EXCEPTION_LISTENER_ID_PREFIX.$firewallName;
        $container
            ->setDefinition($firewallConfigId, new ChildDefinition(TwoFactorFactory::KERNEL_EXCEPTION_LISTENER_DEFINITION_ID))
            ->replaceArgument(0, $firewallName)
            ->replaceArgument(2, new Reference($authRequiredHandlerId))
            ->addTag('kernel.event_subscriber');
    }

    public function createAccessListener(ContainerBuilder $container, string $firewallName, string $twoFactorFirewallConfigId): void
    {
        $firewallConfigId = TwoFactorFactory::KERNEL_ACCESS_LISTENER_ID_PREFIX.$firewallName;
        $container
            ->setDefinition($firewallConfigId, new ChildDefinition(TwoFactorFactory::KERNEL_ACCESS_LISTENER_DEFINITION_ID))
            ->replaceArgument(0, new Reference($twoFactorFirewallConfigId));
    }

    public function createFormListener(ContainerBuilder $container, string $firewallName, string $twoFactorFirewallConfigId): void
    {
        $firewallConfigId = TwoFactorFactory::FORM_LISTENER_ID_PREFIX.$firewallName;
        $container
            ->setDefinition($firewallConfigId, new ChildDefinition(TwoFactorFactory::FORM_LISTENER_DEFINITION_ID))
            ->replaceArgument(0, new Reference($twoFactorFirewallConfigId))
            ->addTag('kernel.event_subscriber');
    }

    public function createExpirationListener(ContainerBuilder $container, string $firewallName, string $twoFactorFirewallConfigId): void
    {
        $listenerId = TwoFactorFactory::EXPIRATION_LISTENER_ID_PREFIX.$firewallName;
        $container
            ->setDefinition($listenerId, new ChildDefinition(TwoFactorFactory::EXPIRATION_LISTENER_DEFINITION_ID))
            ->replaceArgument(0, new Reference($twoFactorFirewallConfigId))
            ->addTag('kernel.event_subscriber');
    }
}
