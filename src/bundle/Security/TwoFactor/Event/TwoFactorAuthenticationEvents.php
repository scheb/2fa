<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\TwoFactor\Event;

/**
 * @final
 */
class TwoFactorAuthenticationEvents
{
    /**
     * When two-factor authentication is required from the user. This normally results in a redirect to the two-factor
     * authentication form.
     */
    public const REQUIRE = 'scheb_two_factor.authentication.require';

    /**
     * When the two-factor authentication form is shown.
     */
    public const FORM = 'scheb_two_factor.authentication.form';

    /**
     * When two-factor authentication is attempted, dispatched before the code is checked.
     */
    public const ATTEMPT = 'scheb_two_factor.authentication.attempt';

    /**
     * When two-factor authentication was successful (code was valid) for a single provider.
     */
    public const SUCCESS = 'scheb_two_factor.authentication.success';

    /**
     * When two-factor authentication failed (code was invalid) for a single provider.
     */
    public const FAILURE = 'scheb_two_factor.authentication.failure';

    /**
     * When the entire two-factor authentication process was completed successfully, that means two-factor authentication
     * was successful for all providers and the user is now fully authenticated.
     */
    public const COMPLETE = 'scheb_two_factor.authentication.complete';

    /**
     * When the two-factor authentication code is checked, right before the two-factor code is handed to the
     * actual providers.
     */
    public const CHECK = 'scheb_two_factor.authentication.check';

    /**
     * Right after a two-factor authentication code was checked, when the code was valid.
     */
    public const CODE_VALID = 'scheb_two_factor.authentication.code_valid';

    /**
     * Right after a two-factor authentication code was checked, when the code was invalid.
     */
    public const CODE_INVALID = 'scheb_two_factor.authentication.code_invalid';

    /**
     * When the two-factor code has been used already.
     */
    public const CODE_REUSED = 'scheb_two_factor.authentication.code_reused';

    /**
     * When the two-factor authentication process has expired because the configured time limit was exceeded.
     */
    public const EXPIRED = 'scheb_two_factor.authentication.expired';
}
