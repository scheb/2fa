scheb/2fa
=========

This bundle provides **[two-factor authentication](https://en.wikipedia.org/wiki/Multi-factor_authentication) for your
[Symfony](https://symfony.com/) application**.

[![Build Status](https://github.com/scheb/2fa/actions/workflows/ci.yaml/badge.svg?branch=8.x)](https://github.com/scheb/2fa/actions?query=workflow%3ACI+branch%3A8.x)
[![Code Coverage](https://codecov.io/gh/scheb/2fa/branch/8.x/graph/badge.svg)](https://app.codecov.io/gh/scheb/2fa/branch/8.x)
[![Latest Stable Version](https://img.shields.io/packagist/v/scheb/2fa-bundle)](https://packagist.org/packages/scheb/2fa-bundle)
[![Monthly Downloads](https://img.shields.io/packagist/dm/scheb/2fa-bundle)](https://packagist.org/packages/scheb/2fa-bundle/stats)
[![Total Downloads](https://img.shields.io/packagist/dt/scheb/2fa-bundle)](https://packagist.org/packages/scheb/2fa-bundle/stats)
[![License](https://poser.pugx.org/scheb/2fa/license.svg)](https://packagist.org/packages/scheb/2fa)

<p align="center"><img alt="SchebTwoFactorBundle Logo" src="doc/2fa-logo.svg" /></p>

ℹ️ The repository contains bundle versions ≥ 5, which are compatible with Symfony 4.4 or later. The older (unsupported)
   versions are located in the [scheb/two-factor-bundle](https://github.com/scheb/two-factor-bundle) repository.

---

The bundle is split into sub-packages, so you can choose the exact feature set you need and keep installed dependencies
to a minimum.

Core features are provided by `scheb/2fa-bundle`:

- Interface for custom two-factor authentication methods
- Trusted IPs
- Multi-factor authentication (more than 2 steps)
- CSRF protection
- Brute-force protection
- Authentication code reuse protection
- Whitelisted routes (accessible during two-factor authentication)
- Fully customizable conditions when to perform two-factor authentication

Additional features:

- Trusted devices (once passed, no more two-factor authentication on that device) (`scheb/2fa-trusted-device`)
- Single-use backup codes for when you don't have access to the second factor device (`scheb/2fa-backup-code`)
- QR codes to scan with your mobile device

Two-factor authentication methods:

- [TOTP authentication](https://en.wikipedia.org/wiki/Time-based_One-time_Password_algorithm) (`scheb/2fa-totp`)
- [Google Authenticator](https://en.wikipedia.org/wiki/Google_Authenticator) (`scheb/2fa-google-authenticator`)
- Authentication code via email (`scheb/2fa-email`)

Installation
-------------
Follow the [installation instructions](https://symfony.com/bundles/SchebTwoFactorBundle/8.x/installation.html).

Documentation
-------------
Detailed documentation of all features can be found on the
[Symfony Bundles Documentation](https://symfony.com/bundles/SchebTwoFactorBundle/8.x/index.html) website.

Demo
----
This repository contains a small test application that can be quickly set-up locally to test two-factor authentication
in a real Symfony environment. Check out the readme file in the [`app` folder](app/README.md) for more details.

For a live demo of this application, visit [https://2fa.scheb.de](https://2fa.scheb.de).

Version Guidance
----------------

| Version            | Status                   | Symfony Version  |
|--------------------|--------------------------|------------------|
| [1.x][v1-repo]     | EOL                      | >= 2.1, < 2.7    |
| [2.x][v2-repo]     | EOL                      | ^2.6, ^3.0, ^4.0 |
| [3.x][v3-repo]     | EOL                      | 3.4, ^4.0, ^5.0  |
| [4.x][v4-repo]     | EOL                      | 3.4, ^4.0, ^5.0  |
| [5.x][v5-repo]     | EOL                      | 4.4, ^5.0        |
| [6.x][v6-repo]     | EOL                      | 5.4, ^6.0        |
| [7.x][v7-repo]     | Bug & security fixes     | 6.4, ^7.0        |
| **[8.x][v8-repo]** | New features + Bug fixes | 7.4, ^8.0        |

[v1-repo]: https://github.com/scheb/two-factor-bundle/tree/1.x
[v2-repo]: https://github.com/scheb/two-factor-bundle/tree/2.x
[v3-repo]: https://github.com/scheb/two-factor-bundle/tree/3.x
[v4-repo]: https://github.com/scheb/two-factor-bundle/tree/4.x
[v5-repo]: https://github.com/scheb/2fa/tree/5.x
[v6-repo]: https://github.com/scheb/2fa/tree/6.x
[v7-repo]: https://github.com/scheb/2fa/tree/7.x
[v8-repo]: https://github.com/scheb/2fa/tree/8.x

License
-------
This software is available under the [MIT license](LICENSE).

Security
--------
For information about the security policy and know security issues, see [SECURITY.md](SECURITY.md).

Contributing
------------
Want to contribute to this project? See [CONTRIBUTING.md](CONTRIBUTING.md).

Support Me
----------
I'm developing this library since 2014. I love to hear from people using it, giving me the motivation to keep working
on my open source projects.

If you want to let me know you're finding it useful, please consider giving it a star ⭐ on GitHub.

If you love my work and want to say thank you, you can support me via
[GitHub Sponsors](https://github.com/sponsors/scheb) 💖 or help me out for a beer 🍻️
[via PayPal](https://paypal.me/ChristianScheb).
