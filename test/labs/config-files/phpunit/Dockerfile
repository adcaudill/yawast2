# A PHP site whose web root is the Composer project: vendor/ is served.
FROM composer:2 AS vendor
ARG PHPUNIT=5.6.2
WORKDIR /app
RUN echo '{"config":{"platform":{"php":"7.0.33"},"policy":{"advisories":{"block":false}},"audit":{"block-insecure":false}}}' > composer.json && \
    composer require --no-interaction phpunit/phpunit:${PHPUNIT} >/dev/null
FROM php:7.0-apache
COPY --from=vendor /app/vendor /var/www/html/vendor
RUN printf '<html><head><title>Acme</title></head><body><h1>Acme</h1></body></html>\n' > /var/www/html/index.php
