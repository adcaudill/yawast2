# vulhub's ImageMagick build (MIT; base/imagemagick/7.1.0-49 and its php/),
# on Debian 12 without Ghostscript, at the release given, with vulhub's
# upload page (index.php: an upload resized with convert). 7.1.0-49:
# CVE-2022-44268; 7.1.1-0: fixed.
FROM debian:bookworm-slim
ARG IM_VERSION=7.1.0-49
RUN set -ex \
    && apt-get update \
    && apt-get install -y --no-install-recommends automake autoconf libtool pkg-config wget ca-certificates xz-utils gcc g++ make \
        libpng-dev libjpeg62-turbo-dev zlib1g-dev libltdl-dev php-cli \
    && wget -qO- https://github.com/ImageMagick/ImageMagick/archive/${IM_VERSION}.tar.gz \
        | tar xz --strip-components=1 -C /usr/src \
    && cd /usr/src \
    && ./configure --prefix=/usr --disable-dependency-tracking --without-x \
    && make -j4 \
    && make install \
    && ldconfig /usr/lib \
    && rm -rf /var/lib/apt/lists/* /usr/src/*
COPY index.php /var/www/html/index.php
WORKDIR /var/www/html
EXPOSE 8080
CMD ["php", "-t", "/var/www/html", "-S", "0.0.0.0:8080"]
