<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\DependencyInjection\Compiler;

use PHPUnit\Framework\Attributes\Test;
use Scheb\TwoFactorBundle\DependencyInjection\Compiler\TwoFactorSharedContextCompilerPass;
use Scheb\TwoFactorBundle\DependencyInjection\Factory\Security\TwoFactorFactory;
use Scheb\TwoFactorBundle\DependencyInjection\Factory\Security\TwoFactorServicesFactory;
use Scheb\TwoFactorBundle\Tests\TestCase;
use Symfony\Bundle\SecurityBundle\DependencyInjection\SecurityExtension;
use Symfony\Component\DependencyInjection\Argument\IteratorArgument;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use function array_keys;
use function array_map;

class TwoFactorSharedContextCompilerPassTest extends TestCase
{
    private const string ACCESS_LISTENER_ID_PREFIX = 'security.authentication.access_listener.two_factor.';

    private TwoFactorSharedContextCompilerPass $compilerPass;
    private ContainerBuilder $container;

    protected function setUp(): void
    {
        $this->container = new ContainerBuilder();
        $this->compilerPass = new TwoFactorSharedContextCompilerPass();
    }

    /**
     * @param array<string,array{context?: string|null, two_factor?: bool, security?: bool}> $firewalls
     */
    private function stubFirewalls(array $firewalls): void
    {
        $this->container->setParameter('security.firewalls', array_keys($firewalls));

        foreach ($firewalls as $firewallName => $options) {
            $config = $this->container->setDefinition('security.firewall.map.config.'.$firewallName, new ChildDefinition('security.firewall.config'));
            $listeners = [];

            if ($options['security'] ?? true) {
                $config->replaceArgument(6, $options['context'] ?? null);
                $listeners[] = new Reference('security.channel_listener');
            }

            if ($options['two_factor'] ?? false) {
                $this->container->setDefinition(self::ACCESS_LISTENER_ID_PREFIX.$firewallName, new ChildDefinition('scheb_two_factor.security.access_listener'));
                $listeners[] = new Reference(self::ACCESS_LISTENER_ID_PREFIX.$firewallName);
            }

            $this->container
                ->setDefinition('security.firewall.map.context.'.$firewallName, new ChildDefinition('security.firewall.context'))
                ->replaceArgument(0, new IteratorArgument($listeners));
        }
    }

    /**
     * @return string[]
     */
    private function getFirewallListeners(string $firewallName): array
    {
        $listeners = $this->container->getDefinition('security.firewall.map.context.'.$firewallName)->getArgument(0);
        $this->assertInstanceOf(IteratorArgument::class, $listeners);

        return array_map(static fn (Reference $reference): string => (string) $reference, $listeners->getValues());
    }

    /**
     * @param string[] $expectedListenerIds
     */
    private function assertFirewallListeners(string $firewallName, array $expectedListenerIds): void
    {
        $this->assertEquals($expectedListenerIds, $this->getFirewallListeners($firewallName));
    }

    #[Test]
    public function process_noSecurityFirewalls_doNothing(): void
    {
        $this->compilerPass->process($this->container);

        $this->assertCount(1, $this->container->getDefinitions()); // Only the service container itself
    }

    #[Test]
    public function process_firewallSharesContextWithTwoFactorFirewall_addAccessListener(): void
    {
        $this->stubFirewalls([
            'api' => ['context' => 'main'],
            'main' => ['context' => 'main', 'two_factor' => true],
            'admin' => ['context' => 'main'],
        ]);

        $this->compilerPass->process($this->container);

        $this->assertFirewallListeners('api', ['security.channel_listener', self::ACCESS_LISTENER_ID_PREFIX.'main']);
        $this->assertFirewallListeners('admin', ['security.channel_listener', self::ACCESS_LISTENER_ID_PREFIX.'main']);
    }

    #[Test]
    public function process_twoFactorFirewall_keepOwnAccessListener(): void
    {
        $this->stubFirewalls([
            'main' => ['context' => 'shared', 'two_factor' => true],
            'other' => ['context' => 'shared', 'two_factor' => true],
        ]);

        $this->compilerPass->process($this->container);

        $this->assertFirewallListeners('main', ['security.channel_listener', self::ACCESS_LISTENER_ID_PREFIX.'main']);
        $this->assertFirewallListeners('other', ['security.channel_listener', self::ACCESS_LISTENER_ID_PREFIX.'other']);
    }

    #[Test]
    public function process_firewallWithDifferentContext_doNotAddAccessListener(): void
    {
        $this->stubFirewalls([
            'main' => ['context' => 'main', 'two_factor' => true],
            'other' => ['context' => 'other'],
            'stateless' => ['context' => null],
            'disabled' => ['security' => false],
        ]);

        $this->compilerPass->process($this->container);

        $this->assertFirewallListeners('other', ['security.channel_listener']);
        $this->assertFirewallListeners('stateless', ['security.channel_listener']);
        $this->assertFirewallListeners('disabled', []);
    }

    #[Test]
    public function process_sharedContextWithoutTwoFactorFirewall_doNotAddAccessListener(): void
    {
        $this->stubFirewalls([
            'main' => ['context' => 'shared'],
            'other' => ['context' => 'shared'],
        ]);

        $this->compilerPass->process($this->container);

        $this->assertFirewallListeners('main', ['security.channel_listener']);
        $this->assertFirewallListeners('other', ['security.channel_listener']);
    }

    #[Test]
    public function process_firewallsOfSecurityExtension_addAccessListenerToSharedContext(): void
    {
        $this->container->setParameter('kernel.debug', false);
        $securityExtension = new SecurityExtension();
        $securityExtension->addAuthenticatorFactory(new TwoFactorFactory(new TwoFactorServicesFactory()));
        $securityExtension->load([
            [
                'providers' => ['users' => ['id' => 'user_provider']],
                'firewalls' => [
                    'disabled' => ['pattern' => '^/disabled', 'security' => false],
                    'api' => ['pattern' => '^/api', 'context' => 'main'],
                    'stateless' => ['pattern' => '^/stateless', 'stateless' => true],
                    'other' => ['pattern' => '^/other'],
                    'main' => ['two_factor' => []],
                ],
            ],
        ], $this->container);

        $this->compilerPass->process($this->container);

        $accessListenerId = self::ACCESS_LISTENER_ID_PREFIX.'main';
        $this->assertContains($accessListenerId, $this->getFirewallListeners('api'));
        $this->assertCount(1, array_keys($this->getFirewallListeners('main'), $accessListenerId, true));
        $this->assertNotContains($accessListenerId, $this->getFirewallListeners('disabled'));
        $this->assertNotContains($accessListenerId, $this->getFirewallListeners('stateless'));
        $this->assertNotContains($accessListenerId, $this->getFirewallListeners('other'));
    }
}
