# OpenSSL built from source at the release given (VERSION, a git tag such
# as OpenSSL_1_0_1f), with zlib (TLS compression) and SSL 2.0 where the
# release still has them, and a self-signed RSA certificate. Ubuntu
# 14.04's compiler builds the old releases as they were.
FROM ubuntu:14.04 AS build
ARG VERSION=OpenSSL_1_0_1f
ARG CONFIG="zlib enable-ssl2 enable-ssl3 enable-weak-ssl-ciphers"
RUN apt-get update -q && apt-get install -yq --no-install-recommends build-essential zlib1g-dev perl curl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://github.com/openssl/openssl/archive/refs/tags/${VERSION}.tar.gz | tar -xz -C /tmp && \
    cd /tmp/openssl-${VERSION} && \
    ./config --prefix=/opt/openssl ${CONFIG} no-shared >/dev/null && \
    (make -s depend >/dev/null 2>&1 || true) && make -s >/dev/null 2>&1 && \
    (make -s install_sw >/dev/null 2>&1 || (mkdir -p /opt/openssl/bin /opt/openssl/ssl && cp apps/openssl /opt/openssl/bin/ && cp apps/openssl.cnf /opt/openssl/ssl/)) && /opt/openssl/bin/openssl version
# The certificate comes from a current OpenSSL, the same for every release.
FROM alpine:3.21 AS cert
RUN apk add --no-cache openssl && \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 30 -subj "/CN=localhost"
FROM ubuntu:14.04
COPY --from=build /opt/openssl /opt/openssl
COPY --from=cert /key.pem /cert.pem /
RUN /opt/openssl/bin/openssl version
ENV PATH=/opt/openssl/bin:$PATH
EXPOSE 8443
