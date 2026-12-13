FROM php:8.3-apache
RUN apt-get update && apt-get install -y --no-install-recommends unzip git && rm -rf /var/lib/apt/lists/*
COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
WORKDIR /var/www/html
RUN composer require --no-interaction twig/twig:^3 smarty/smarty:^5 && mkdir -p /tmp/smarty && chown www-data /tmp/smarty
RUN a2enmod rewrite && printf '<Directory /var/www/html>\n  FallbackResource /index.php\n</Directory>\n' > /etc/apache2/conf-enabled/fallback.conf
COPY index.php /var/www/html/index.php
