FROM php:8.3-apache
RUN apt-get update && apt-get install -y --no-install-recommends libldap2-dev && docker-php-ext-install ldap && rm -rf /var/lib/apt/lists/*
COPY www/ /var/www/html/
