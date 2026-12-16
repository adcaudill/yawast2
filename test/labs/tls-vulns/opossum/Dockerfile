# Apache httpd with mod_ssl's SSLEngine optional on its plain HTTP port,
# which offered RFC 2817's upgrade to TLS until 2.4.64 removed it (Opossum,
# CVE-2025-49812). VERSION is the release.
ARG VERSION=2.4.63
FROM httpd:${VERSION}
ARG MODE=optional
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout /usr/local/apache2/conf/server.key \
      -out /usr/local/apache2/conf/server.crt -days 30 -subj "/CN=localhost" 2>/dev/null && \
    sed -i -e 's/^#\(LoadModule ssl_module\)/\1/' -e 's/^#\(LoadModule socache_shmcb_module\)/\1/' /usr/local/apache2/conf/httpd.conf && \
    printf '<VirtualHost *:80>\n  SSLEngine %s\n  SSLCertificateFile conf/server.crt\n  SSLCertificateKeyFile conf/server.key\n</VirtualHost>\n' "$MODE" \
      >> /usr/local/apache2/conf/httpd.conf
