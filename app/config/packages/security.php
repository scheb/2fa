<?php

declare(strict_types=1);

use App\Entity\User;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\Security\Core\User\InMemoryUser;

return static function (ContainerConfigurator $containerConfigurator): void {
    $containerConfigurator->extension('security', [
        'providers' => [
            'customers' => [
                'memory' => [
                    'users' => [
                        'customer' => ['password' => 'test'],
                    ],
                ],
            ],
            'our_db_provider' => [
                'entity' => [
                    'class' => User::class,
                    'property' => 'username',
                ],
            ],
        ],
        'password_hashers' => [
            User::class => ['algorithm' => 'sha1'],
            InMemoryUser::class => 'plaintext',
        ],
        'firewalls' => [
            'dev' => [
                'pattern' => '^/(_(profiler|wdt)|css|images|js)/',
                'security' => false,
            ],
            'api' => [
                'pattern' => '^/api',
                'lazy' => true,
                'context' => 'main',
                'provider' => 'our_db_provider',
            ],
            'shop' => [
                'pattern' => '^/shop',
                'context' => 'main',
                'provider' => 'customers',
                'form_login' => [
                    'login_path' => 'shop_login',
                    'check_path' => 'shop_login',
                ],
                'two-factor' => [
                    'auth_form_path' => 'shop_2fa_login',
                    'check_path' => 'shop_2fa_login_check',
                ],
            ],
            'main' => [
                'lazy' => true,
                'pattern' => '^/',
                'provider' => 'our_db_provider',
                'login_throttling' => [
                    'max_attempts' => 3,
                    'interval' => '5 minutes',
                ],
                'form_login' => [
                    'login_path' => '_security_login',
                    'check_path' => '_security_login',
                    'use_referer' => true,
                ],
                'logout' => [
                    'path' => '_security_logout',
                    'target' => 'home',
                ],
                'two-factor' => [
                    'auth_form_path' => '2fa_login',
                    'check_path' => '2fa_login_check',
                    'auth_code_parameter_name' => '_auth_code',
                    'trusted_parameter_name' => '_trusted',
                    'multi_factor' => true,
                    'provider' => 'our_db_provider',
                    'prepare_on_login' => true,
                    'prepare_on_access_denied' => true,
                    'enable_csrf' => true,
                ],
                'remember_me' => [
                    'secret' => '%kernel.secret%',
                    'lifetime' => 604800,
                    'path' => '/',
                ],
            ],
        ],
        'access_control' => [
            ['path' => '^/alwaysAccessible', 'role' => 'PUBLIC_ACCESS'],
            ['path' => '^/api/public', 'role' => 'PUBLIC_ACCESS'],
            ['path' => '^/style.css', 'role' => 'PUBLIC_ACCESS'],
            ['path' => '^/login', 'role' => 'PUBLIC_ACCESS'],
            ['path' => '^/shop/login', 'role' => 'PUBLIC_ACCESS'],
            ['path' => '^/shop/2fa', 'role' => 'IS_AUTHENTICATED_2FA_IN_PROGRESS'],
            ['path' => '^/2fa', 'role' => 'IS_AUTHENTICATED_2FA_IN_PROGRESS'],
            ['path' => '^/authenticated$', 'role' => 'IS_AUTHENTICATED'],
            ['path' => '^/authenticatedExpression$', 'allow_if' => 'is_authenticated()'],
            ['path' => '^/members', 'role' => ['ROLE_USER', 'ROLE_ADMIN']],
        ],
    ]);
};
