<?php

declare(strict_types=1);

use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

return static function (RoutingConfigurator $routingConfigurator): void {
    $routingConfigurator->add('shop_login', '/shop/login');

    $routingConfigurator->add('shop_2fa_login', '/shop/2fa')
        ->controller([
            'scheb_two_factor.form_controller',
            'form',
        ]);

    $routingConfigurator->add('shop_2fa_login_check', '/shop/2fa_check');
};
