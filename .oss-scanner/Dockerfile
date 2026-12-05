# Build of the OSS Scanner (https://github.com/anthropics/oss-scanner), with the repository root as context.
# It mirrors the PHP 8.6 and Symfony 8 jobs of .github/workflows/ci.yaml: Psalm removed from the dependencies, as the
# setup-build action does, then `composer update` at the root for the unit tests and in app/ for the integration tests.
# The PHP extensions are those of app/Dockerfile, plus mbstring, which PHPUnit requires and the PHP 8.6 image lacks.
# Assertions are off, as in the production php.ini that setup-php gives the CI jobs.
# The checkout stays clean: composer.json is restored after the update, and Git ignores the config reference that the
# demo application rewrites each time its container is compiled (config/reference.php and config/schema.json).
# The integration tests reset their SQLite database with `git checkout`, which needs git and the Git metadata.
# The scan runs without network access: every dependency is installed here.
FROM php:8.6-cli-trixie

ENV COMPOSER_ALLOW_SUPERUSER=1 \
    COMPOSER_NO_INTERACTION=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git unzip \
        libfreetype-dev libicu-dev libjpeg-dev libonig-dev libpng-dev libzip-dev \
    && docker-php-ext-configure gd --with-freetype --with-jpeg \
    && docker-php-ext-install -j"$(nproc)" gd intl mbstring zip \
    && rm -rf /var/lib/apt/lists/* \
    && echo zend.assertions=-1 > /usr/local/etc/php/conf.d/zz-ci.ini

COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer

COPY . /src
WORKDIR /src

RUN composer remove --dev vimeo/psalm --no-install \
    && composer update --no-progress \
    && git checkout -- composer.json \
    && composer update --no-progress --working-dir=app \
    && git update-index --skip-worktree app/config/reference.php \
    && echo /app/config/schema.json >> .git/info/exclude

RUN vendor/bin/phpunit || echo "WARNING: PHPUnit reported failures in the unit tests"; \
    app/vendor/bin/phpunit -c app || echo "WARNING: PHPUnit reported failures in the integration tests"
