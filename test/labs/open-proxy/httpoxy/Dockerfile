FROM composer:2 AS vendor
WORKDIR /app
# Guzzle 6.2.0 is vulnerable on purpose (httpoxy): let Composer install it.
RUN echo '{"config":{"platform":{"php":"7.0.8"},"policy":{"advisories":{"block":false}},"audit":{"block-insecure":false}}}' > composer.json && \
    composer require --no-interaction guzzlehttp/guzzle:6.2.0
FROM php:7.0.8-fpm
COPY --from=vendor /app/vendor /var/www/html/vendor
COPY src/index.php /var/www/html/index.php
