# uWSGI with its PHP plugin, as vulhub builds it (MIT), at the version
# given; Debian stretch from the archive.
FROM debian:stretch
ARG UWSGI=2.0.17
RUN set -ex && \
    printf 'deb http://archive.debian.org/debian stretch main\ndeb http://archive.debian.org/debian-security stretch/updates main\n' > /etc/apt/sources.list && \
    echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99archive && \
    apt-get update && \
    apt-get install --no-install-recommends -y libphp7.0-embed ca-certificates wget build-essential python-dev php7.0-dev libonig-dev libqdbm-dev libz-dev libxml2-dev && \
    wget -qO- https://github.com/unbit/uwsgi/archive/${UWSGI}.tar.gz | tar xz -C /usr/src --strip-components=1 && \
    cd /usr/src && make && \
    python uwsgiconfig.py --plugin plugins/php && \
    python uwsgiconfig.py --plugin plugins/http && \
    cp uwsgi php_plugin.so http_plugin.so / && \
    mkdir -p /var/www && \
    apt-get purge --autoremove -y build-essential wget && \
    rm -rf /usr/src /var/lib/apt/lists/* && \
    echo '<?php echo "yawast uwsgi lab";' > /var/www/index.php
COPY uwsgi.ini /etc/uwsgi.ini
WORKDIR /
CMD ["/uwsgi", "/etc/uwsgi.ini"]
