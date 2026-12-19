# vulhub's Cacti build (MIT), at the release given.
FROM php:7.4-apache
ARG CACTI=1.2.25

LABEL maintainer="phithon <root@leavesongs.com>"

# Bullseye's security mirror now answers 404 for packages its index lists
# (its support has ended): the lab goes without it.
RUN set -ex \
    && (sed -i '/bullseye-security/d' /etc/apt/sources.list || true) \
    && apt-get update \
    && apt-get install -y --no-install-recommends rrdtool snmp wget ca-certificates libsnmp-dev default-mysql-client \
        wait-for-it libjpeg62-turbo-dev libpng-dev libfreetype6-dev libgmp-dev libldap2-dev libicu-dev

RUN set -ex \
    && docker-php-ext-configure gd --with-freetype --with-jpeg \
    && docker-php-ext-install pdo_mysql snmp gmp ldap sockets gd pcntl intl

RUN set -ex \
    && wget -qO- https://files.cacti.net/cacti/linux/cacti-${CACTI}.tar.gz | tar zx -C /var/www/html --strip-components 1

COPY config.php /var/www/html/include/config.php
COPY cacti.ini /usr/local/etc/php/conf.d/cacti.ini

RUN set -ex \
    && chown www-data:www-data -R /var/www/html
