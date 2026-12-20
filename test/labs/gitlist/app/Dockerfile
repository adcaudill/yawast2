# vulhub's GitList build (MIT; base/gitlist/0.6.0 and gitlist/CVE-2018-1000533:
# one example repository under /data), at the release given (0.6.0:
# CVE-2018-1000533; 1.0.0: fixed).
FROM php:7.1-apache
ARG GITLIST=0.6.0
COPY config.ini /var/www/html/
RUN set -ex \
    && sed -i 's|deb.debian.org|archive.debian.org|g; s|security.debian.org|archive.debian.org|g; /stretch-updates/d' /etc/apt/sources.list \
    && apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && curl -sL https://github.com/klaussilveira/gitlist/releases/download/${GITLIST}/gitlist-${GITLIST}.tar.gz \
        | tar --strip-components 1 -C /var/www/html -xzf - \
    && mkdir -p /var/www/html/cache && chmod 777 /var/www/html/cache \
    && a2enmod rewrite \
    && mkdir -p /data/example && cd /data/example \
    && printf '# example repository\n\nThis is an example repository for the lab\n' > README.md \
    && git init -q && git config --global user.name lab && git config --global user.email lab@lab.invalid \
    && git add . && git commit -qm "add readme" \
    && chown -R www-data /data
