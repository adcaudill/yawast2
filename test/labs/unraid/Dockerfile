# Unraid's web interface, from its public repository, on nginx and PHP 7.3.
FROM python:3.13-slim-bookworm AS files
ARG VERSION SHA256
ADD --checksum=sha256:$SHA256 https://codeload.github.com/limetech/webgui/zip/refs/tags/$VERSION /webgui.zip
# unzip, not zipfile: it keeps the links.
RUN apt-get update && apt-get install -y --no-install-recommends unzip && unzip -q /webgui.zip -d / && mv /webgui-$VERSION /emhttp

FROM php:7.3-fpm-alpine
ARG VERSION
RUN apk add --no-cache nginx tzdata
COPY --from=files /emhttp /usr/local/emhttp
COPY nginx.conf /etc/nginx/nginx.conf
COPY state /var/local/emhttp
RUN set -e; sed -i "s/@VERSION@/$VERSION/" /var/local/emhttp/var.ini; echo "version=\"$VERSION\"" > /etc/unraid-version; \
    mkdir -p /boot/config/plugins/dynamix /mnt; ln -sf /usr/share/zoneinfo/Etc/UTC /etc/localtime-copied-from; \
    php -r 'echo "root:".password_hash("Lab-Passw0rd-1", PASSWORD_DEFAULT)."\n";' > /etc/nginx/htpasswd; \
    printf 'short_open_tag=On\nauto_prepend_file=/usr/local/emhttp/webGui/include/local_prepend.php\ndisplay_errors=Off\nlog_errors=On\nerror_log=/dev/stderr\nerror_reporting=E_ERROR|E_PARSE\n' > /usr/local/etc/php/conf.d/unraid.ini
EXPOSE 80
CMD ["sh", "-c", "php-fpm -D && exec nginx -g 'daemon off;'"]
