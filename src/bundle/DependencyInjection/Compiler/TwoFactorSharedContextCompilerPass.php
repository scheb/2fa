<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\DependencyInjection\Compiler;

use Scheb\TwoFactorBundle\DependencyInjection\Factory\Security\TwoFactorFactory;
use Symfony\Component\DependencyInjection\Argument\IteratorArgument;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\OutOfBoundsException;
use Symfony\Component\DependencyInjection\Reference;
use function array_values;
use function is_string;

/**
 * The security token is stored per security context and a context can be shared between multiple firewalls. Firewalls,
 * which share the context with a two-factor firewall, but don't have two-factor authentication configured themselves,
 * would receive the TwoFactorToken without having the access listener, which restricts access in the "2fa in progress"
 * phase. Add the access listener to these firewalls as well.
 *
 * @final
 */
class TwoFactorSharedContextCompilerPass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        if (!$container->hasParameter('security.firewalls')) {
            return;
        }

        /** @var string[] $firewallNames */
        $firewallNames = $container->getParameter('security.firewalls');

        $accessListenerIdByContext = [];
        $firewallsWithoutAccessListenerByContext = [];
        foreach ($firewallNames as $firewallName) {
            $context = $this->getFirewallContextKey($container, $firewallName);
            if (null === $context) {
                continue;
            }

            if ($this->hasAccessListener($container, $firewallName)) {
                $accessListenerIdByContext[$context] ??= TwoFactorFactory::KERNEL_ACCESS_LISTENER_ID_PREFIX.$firewallName;
            } else {
                $firewallsWithoutAccessListenerByContext[$context][] = $firewallName;
            }
        }

        foreach ($accessListenerIdByContext as $context => $accessListenerId) {
            foreach ($firewallsWithoutAccessListenerByContext[$context] ?? [] as $firewallName) {
                $this->addFirewallListener($container, $firewallName, $accessListenerId);
            }
        }
    }

    private function hasAccessListener(ContainerBuilder $container, string $firewallName): bool
    {
        return $container->hasDefinition(TwoFactorFactory::KERNEL_ACCESS_LISTENER_ID_PREFIX.$firewallName);
    }

    private function getFirewallContextKey(ContainerBuilder $container, string $firewallName): string|null
    {
        $firewallConfigId = 'security.firewall.map.config.'.$firewallName;
        if (!$container->hasDefinition($firewallConfigId)) {
            return null;
        }

        // The firewall config is a child definition at this point, the context is its argument 6. The argument is not
        // set when security is disabled for the firewall and it is null when the firewall is stateless.
        try {
            $context = $container->getDefinition($firewallConfigId)->getArgument(6);
        } catch (OutOfBoundsException) {
            return null;
        }

        return is_string($context) ? $context : null;
    }

    private function addFirewallListener(ContainerBuilder $container, string $firewallName, string $listenerId): void
    {
        $firewallContextId = 'security.firewall.map.context.'.$firewallName;
        if (!$container->hasDefinition($firewallContextId)) {
            return;
        }

        // The position doesn't matter, the security bundle sorts the firewall listeners in a later compiler pass
        $listeners = $container->getDefinition($firewallContextId)->getArgument(0);
        if (!$listeners instanceof IteratorArgument) {
            return;
        }

        $listeners->setValues([...array_values($listeners->getValues()), new Reference($listenerId)]);
    }
}
