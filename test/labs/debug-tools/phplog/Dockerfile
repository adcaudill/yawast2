FROM composer:2 AS vendor
WORKDIR /app
RUN composer require --no-interaction ccampbell/chromephp firephp/firephp-core >/dev/null
FROM php:8.3-apache
COPY --from=vendor /app/vendor /var/www/html/vendor
COPY index.php /var/www/html/index.php
