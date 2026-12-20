ARG PHP_SERIES=8.4
FROM php:${PHP_SERIES}-fpm-bookworm

COPY --from=mlocati/php-extension-installer /usr/bin/install-php-extensions /usr/local/bin/

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    unzip \
    curl \
    patch \
    mariadb-client \
    msmtp \
    && rm -rf /var/lib/apt/lists/*

RUN install-php-extensions \
    bcmath \
    ftp \
    gd \
    intl \
    opcache \
    pdo_mysql \
    redis \
    soap \
    sockets \
    sodium \
    xsl \
    zip

COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer

ARG UID=1000
ARG GID=1000

RUN groupmod -o -g ${GID} www-data \
    && usermod -o -u ${UID} -g ${GID} www-data \
    && mkdir -p /var/www/html /var/www/locksonar /var/www/.composer \
    && chown -R www-data:www-data /var/www

COPY docker/php/php.ini /usr/local/etc/php/conf.d/99-magento.ini

USER www-data
WORKDIR /var/www/html
