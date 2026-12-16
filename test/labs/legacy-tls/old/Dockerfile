# OpenSSL 1.0.1f (Ubuntu 14.04), as old as badssl.com's servers: RC4,
# 3DES, and DHE with the server's own 1024-bit group. The services in
# compose.yaml choose the suites.
FROM ubuntu:14.04
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 30 -subj "/CN=localhost" 2>/dev/null && \
    openssl dhparam -out /dh1024.pem 1024 2>/dev/null
EXPOSE 8443
