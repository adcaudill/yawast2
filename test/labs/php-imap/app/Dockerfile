# vulhub's mail server test page (MIT; php/CVE-2018-19518: the host name
# given to imap_open) on the PHP image given. 5.6.38: CVE-2018-19518; 8.2
# (with the imap extension added): fixed (rsh off unless
# imap.enable_insecure_rsh).
ARG BASE=vulhub/php:5.6.38-apache
FROM ${BASE}
ARG IMAP=no
RUN if [ "$IMAP" = yes ]; then \
      apt-get update && apt-get install -y --no-install-recommends libc-client2007e-dev libkrb5-dev rsh-redone-client \
      && docker-php-ext-configure imap --with-kerberos --with-imap-ssl \
      && docker-php-ext-install imap && rm -rf /var/lib/apt/lists/*; \
    fi
COPY index.php /var/www/html/index.php
