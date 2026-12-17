Configuration
=============

This is an overview of all the configuration options available:

Bundle Configuration
--------------------

.. code-block:: yaml

   # config/packages/scheb_2fa.yaml
   scheb_two_factor:

       # Trusted device feature
       trusted_device:
           enabled: false                 # If the trusted device feature should be enabled
           manager: acme.custom_trusted_device_manager  # Use a custom trusted device manager
           lifetime: 5184000              # Lifetime of the trusted device token
           extend_lifetime: false         # Automatically extend lifetime of the trusted cookie on re-login
           key: null                      # Encryption key for JWT token, must be at least 32 characters. If not set the
                                          # application's kernel.secret is used.
           cookie_name: trusted_device    # Name of the trusted device cookie
           cookie_secure: false           # true|false|auto Set the 'Secure' (HTTPS Only) flag on the trusted device cookie
           cookie_same_site: "lax"        # The same-site option of the cookie, can be "lax", "strict" or null
           cookie_domain: ".example.com"  # Domain to use when setting the cookie, fallback to the request domain if not set
           cookie_path: "/"               # Path to use when setting the cookie

       # Backup codes feature
       backup_codes:
           enabled: false                 # If the backup code feature should be enabled
           manager: acme.custom_backup_code_manager  # Use a custom backup code manager

       # Email authentication config
       email:
           enabled: true                  # If email authentication should be enabled, default false
           mailer: acme.custom_mailer_service  # Use alternative service to send the authentication code
           code_generator: acme.custom_code_generator_service  # Use alternative service to generate authentication code
           sender_email: me@example.com   # Sender email address
           sender_name: John Doe          # Sender name
           digits: 4                      # Number of digits in authentication code
           template: security/2fa_form.html.twig   # Template used to render the authentication form
           form_renderer: acme.custom_form_renderer  # Use a custom form renderer service

       # Google Authenticator config
       google:
           enabled: true                  # If Google Authenticator should be enabled, default false
           server_name: Server Name       # Server name used in QR code
           issuer: Issuer Name            # Issuer name used in QR code
           digits: 6                      # Number of digits in authentication code
           leeway: 0                      # Acceptable time drift in seconds, must be less or equal than 30 seconds
           template: security/2fa_form.html.twig   # Template used to render the authentication form
           form_renderer: acme.custom_form_renderer  # Use a custom form renderer service

       # TOTP authentication config
       totp:
           enabled: true                  # If TOTP authentication should be enabled, default false
           server_name: Server Name       # Server name used in QR code
           issuer: Issuer Name            # Issuer name used in QR code
           leeway: 0                      # Acceptable time drift in seconds, must be less or equal than the TOTP period
           parameters:                    # Additional parameters added in the QR code
               image: 'https://my-service/img/logo.png'
           template: security/2fa_form.html.twig   # Template used to render the authentication form
           form_renderer: acme.custom_form_renderer  # Use a custom form renderer service

       # The service which is used to persist data in the user object. By default Doctrine is used. If your entity is
       # managed by something else (e.g. an API), you have to implement a custom persister.
       # Must implement Scheb\TwoFactorBundle\Model\PersisterInterface
       persister: acme.custom_persister

       # If your Doctrine user object is managed by a model manager, which is not the default one, you have to
       # set this option. Name of entity manager or null, which uses the default one.
       model_manager_name: ~

       # The security token classes, which trigger two-factor authentication.
       # By default the bundle only reacts to Symfony's username+password authentication. If you want to enable
       # two-factor authentication for other authentication methods, add their security token classes.
       security_tokens:
           - Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken
           - Symfony\Component\Security\Http\Authenticator\Token\PostAuthenticationToken

       # A list of IP addresses or netmasks, which will not trigger two-factor authentication.
       # Supports IPv4, IPv6 and IP subnet masks.
       ip_whitelist:
           - 127.0.0.1  # One IPv4
           - 192.168.0.0/16  # One IPv4 subnet
           - 2001:0db8:85a3:0000:0000:8a2e:0370:7334  # One IPv6
           - 2001:db8:abcd:0012::0/64  # One IPv6 subnet
           # All private IPv4 and IPv6 ranges (available since Symfony 6.4.50, 7.4.23, and 8.1.11).
           # Do not use IpUtils::PRIVATE_SUBNETS: it is a deny list for outgoing requests and includes IPv4-embedding
           # IPv6 prefixes (IPv4-mapped, IPv4-compatible, 6to4, Teredo, NAT64) that cover public IPv4 addresses.
           # If IpUtils::PRIVATE_SUBNETS is configured, those embedding prefixes are ignored automatically, and
           # IPv4-mapped IPv6 addresses are matched against the IPv4 ranges.
           - !php/const Symfony\Component\HttpFoundation\IpUtils::PRIVATE_RANGES

       # If you want to have your own implementation to retrieve the whitelisted IPs.
       # The configuration option "ip_whitelist" becomes meaningless in that case.
       # Must implement Scheb\TwoFactorBundle\Security\TwoFactor\IpWhitelist\IpWhitelistProviderInterface
       ip_whitelist_provider: acme.custom_ip_whitelist_provider

       # If you want to exchange/extend the TwoFactorToken class, which is used by the bundle, you can have a factory
       # service providing your own implementation.
       # Must implement Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenFactoryInterface
       two_factor_token_factory: acme.custom_two_factor_token_factory

       # If you need custom conditions when to perform two-factor authentication.
       # Must implement Scheb\TwoFactorBundle\Security\TwoFactor\Condition\TwoFactorConditionInterface
       two_factor_condition: acme.custom_two_factor_condition

       # If you need custom conditions to decide what two factor provider to prefer.
       # Must implement  Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorProviderDeciderInterface
       two_factor_provider_decider: acme.custom_two_factor_provider_decider

       # If you want to disable multiple uses of the same two-factor code (as recommended by
       # NIST) you can provide a cache implementation that will be used to cache the used codes
       # Must implement Psr\Cache\CacheItemPoolInterface or Symfony\Contracts\Cache\CacheInterface
       # You can use "cache.app", which is a preconfigured cache pool coming with Symfony framework.
       # Remove the key or set the value to an empty string to disable this check
       code_reuse_cache: acme.custom_code_reuse_cache

       # By default the time to cache a 2FA-code is 60 seconds. After that the 2FA code should be
       # invalidated by the 2FA provider anyhow. Should your 2FA provider allow valid codes for
       # more than that, you should increase this amount!
       code_reuse_cache_duration: 60

       # If you need to handle reused codes differently you can create your own EventListener for the
       # Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvents::CODE_REUSED event
       # The default handler throws a Scheb\TwoFactorBundle\Security\Authentication\Exception\ReusedTwoFactorCodeException
       # If that is not what you want, you can provide a different default handler here.
       code_reuse_default_handler: scheb_two_factor.security.listener.throw_exception_on_two_factor_code_reuse


Firewall Configuration
----------------------

.. code-block:: yaml

   # config/packages/security.yaml
   security:
       firewalls:
           your_firewall_name:
               # ...
               two_factor:
                   auth_form_path: /2fa                  # Path or route name of the two-factor form
                   check_path: /2fa_check                # Path or route name of the two-factor code check
                   post_only: true                       # If the check_path should accept the code only as a POST request
                   default_target_path: /                # Where to redirect by default after successful authentication
                   always_use_default_target_path: false # If it should always redirect to default_target_path
                   auth_code_parameter_name: _auth_code  # Name of the parameter for the two-factor authentication code
                                                         # (supports symfony/property-access notation for nested values)
                   trusted_parameter_name: _trusted      # Name of the parameter for the trusted device option
                                                         # (supports symfony/property-access notation for nested values)
                   remember_me_sets_trusted: false       # If remember-me option should also set the trusted device cookie
                   multi_factor: false                   # If ALL active two-factor methods need to be fulfilled
                                                         # (multi-factor authentication)
                   success_handler: acme.custom_success_handler  # Use a custom success handler instead of the default one
                   failure_handler: acme.custom_failure_handler  # Use a custom failure handler instead of the default one

                   # Use a custom authentication required handler instead of the default one
                   # This can be used to modify the default behavior of the bundle, which is always redirecting to the
                   # two-factor authentication form, when two-factor authentication is required.
                   authentication_required_handler: acme.custom_auth_reqired_handler

                   # Some two-factor providers need to be "prepared", usually a code is generated and sent to the user. Per
                   # default, this happens when the two-factor form is shown. But you may want to execute preparation
                   # earlier in the user's journey.
                   prepare_on_login: false          # If the two-factor provider should be prepared right after login
                   prepare_on_access_denied: false  # The the two-factor provider should be prepared when the user has to
                                                    # to complete two-factor authentication to view a page. This would
                                                    # prepare right before redirecting to the two-factor form.

                   # Hard time limit (in seconds) to complete two-factor authentication after it is initiated.
                   # Once exceeded, the 2FA session is terminated and the user must re-authenticate from the first factor.
                   # Set to null or 0 to disable. Note: email 2FA flows may need a higher limit if users wait for emails.
                   time_limit: 300

                   enable_csrf: true                # If CSRF protection should be enabled on the two-factor auth form
                   csrf_parameter: _csrf_token      # The default CSRF parameter name
                                                    # (supports symfony/property-access notation for nested values)
                   csrf_token_id: two_factor        # The default CSRF token id, for generating the token value, it is
                                                    # advised to use a different id per firewall
                   csrf_header: ~                   # Name of the header field, in which a CSRF token may be passed.
                                                    # Default null, so headers are ignored per default.

                   # The id of the service used to generate the CSRF tokens. Per default the one provided by Symfony
                   # is used. You can configure a different one, if you need to use a custom CSRF token manager.
                   csrf_token_manager: security.csrf.token_manager

                   # If you have multiple user providers registered, Symfony's security extension requires you to configure
                   # a user provider. You're forced to configure this node, although it doesn't have any effect on the
                   # TwoFactorBundle. So set this to any of your user providers, it doesn't matter which one.
                   provider: any_user_provider

Two-Factor Authentication Provider Configuration
------------------------------------------------

For detailed information on the authentication methods see the individual documentation:

* :doc:`TOTP </providers/totp>`
* :doc:`Google Authenticator </providers/google>`
* :doc:`Code-via-Email authentication </providers/email>`
