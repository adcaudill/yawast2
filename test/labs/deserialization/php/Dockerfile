FROM php:8.3-apache
RUN cp "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"
COPY index.php /var/www/html/
COPY safe/ /var/www/html/safe/
