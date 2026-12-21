# GLPI's release archive at the version given, on PHP 8.1 with Apache (not
# installed: the bundled files are what the lab is about).
FROM php:8.1-apache
ARG GLPI=10.0.2
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://github.com/glpi-project/glpi/releases/download/${GLPI}/glpi-${GLPI}.tgz" | tar xz -C /var/www/html --strip-components 1 \
    && chown -R www-data:www-data /var/www/html
