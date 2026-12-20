# vulhub's mini_httpd build (MIT; base/mini_httpd), at the release given:
# 1.29 (CVE-2018-18778) or 1.30 (fixed). The patch drops a typedef newer C
# libraries already have.
FROM debian:bookworm-slim
ARG MINI_HTTPD=1.29
COPY debian.patch /debian.patch
RUN set -ex \
    && apt-get update \
    && apt-get install --no-install-recommends -y gcc make libc6-dev patch wget ca-certificates \
    && mkdir -p /usr/src/mini_httpd \
    && wget -qO- https://acme.com/software/mini_httpd/mini_httpd-${MINI_HTTPD}.tar.gz \
        | tar zx -C /usr/src/mini_httpd --strip-components=1 \
    && cd /usr/src/mini_httpd \
    && (patch -N mini_httpd.c < /debian.patch || true) \
    && make \
    && make install \
    && mkdir -p /var/www/html \
    && echo '<html><body>mini_httpd lab</body></html>' > /var/www/html/index.html \
    && rm -rf /usr/src/mini_httpd /var/lib/apt/lists/* /debian.patch
WORKDIR /var/www/html
EXPOSE 8080
# -v: virtual hosts (the host name's directory under the root).
CMD ["mini_httpd", "-p", "8080", "-u", "www-data", "-h", "0.0.0.0", "-D", "-l", "/dev/stdout", "-v", "-T", "utf-8"]
