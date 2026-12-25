# Dolibarr 7.0.5, as published for amd64, on a PHP built for the host.
FROM --platform=linux/amd64 tuxgasy/dolibarr:7.0.5 AS source

FROM php:7.2-apache
RUN sed -i -e 's/deb.debian.org/archive.debian.org/; s/security.debian.org/archive.debian.org/; /-updates/d' /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && apt-get install -y --no-install-recommends mariadb-client libpng-dev libzip-dev \
 && docker-php-ext-install mysqli gd calendar zip \
 && rm -rf /var/lib/apt/lists/*
COPY --from=source /var/www/ /var/www/
COPY --from=source /usr/local/bin/docker-run.sh /usr/local/bin/docker-run.sh
ENV DOLI_VERSION=7.0.5 DOLI_INSTALL_AUTO=1 DOLI_DB_HOST=db DOLI_DB_HOST_PORT=3306 DOLI_DB_NAME=dolibarr DOLI_DB_USER=doli \
    DOLI_DB_PASSWORD=lab DOLI_ADMIN_LOGIN=admin DOLI_ADMIN_PASSWORD=Scan-pass-12345 DOLI_AUTH=dolibarr \
    DOLI_URL_ROOT=http://127.0.0.1:10961 WWW_USER_ID=33 WWW_GROUP_ID=33 PHP_INI_DATE_TIMEZONE=UTC PHP_INI_MEMORY_LIMIT=256M
ENTRYPOINT ["docker-run.sh"]
CMD ["apache2-foreground"]
