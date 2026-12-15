# Servers that negotiate TLS in-band, for yawast tls --starttls: Dovecot
# (LMTP and ManageSieve), INN (NNTP), and xrdp (RDP), with Debian's
# self-signed certificate.
FROM debian:trixie-slim
RUN apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y \
      ssl-cert dovecot-core dovecot-lmtpd dovecot-managesieved dovecot-sieve inn2 xrdp >/dev/null && \
    rm -rf /var/lib/apt/lists/*
COPY dovecot.conf /etc/dovecot/dovecot.conf
COPY readers.conf /etc/news/readers.conf
RUN printf 'tlscertfile: /etc/ssl/certs/ssl-cert-snakeoil.pem\ntlskeyfile: /etc/ssl/private/ssl-cert-snakeoil.key\n' >> /etc/news/inn.conf && \
    chgrp news /etc/ssl/private /etc/ssl/private/ssl-cert-snakeoil.key && chmod g+rx /etc/ssl/private && chmod g+r /etc/ssl/private/ssl-cert-snakeoil.key
