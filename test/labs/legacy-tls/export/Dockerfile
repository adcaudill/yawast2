# OpenSSL 1.0.1f (Ubuntu 14.04): the last builds that still serve export
# suites. RSA export (FREAK) and DHE export (Logjam), with a 512-bit DH
# group, beside a modern suite so a handshake works for the certificate.
FROM ubuntu:14.04
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 30 -subj "/CN=localhost" 2>/dev/null && \
    openssl dhparam -out /dh512.pem 512 2>/dev/null
EXPOSE 8443
CMD ["openssl", "s_server", "-accept", "8443", "-www", "-cert", "/cert.pem", "-key", "/key.pem", "-dhparam", "/dh512.pem", \
     "-cipher", "EXP-RC4-MD5:EXP-EDH-RSA-DES-CBC-SHA:AES128-SHA"]
