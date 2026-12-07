# OpenSSL test servers for the certificate checks' fallbacks: chains Go's
# TLS can't read (a DSA certificate with DHE-DSS suites alone), and a server
# with both an RSA and an ECDSA certificate.
FROM alpine:3.21
RUN apk add --no-cache openssl
WORKDIR /lab
RUN openssl dsaparam -out dsa.param 2048 2>/dev/null && \
    openssl gendsa -out dsa.key dsa.param && \
    openssl req -x509 -new -key dsa.key -out dsa.crt -days 30 -subj "/CN=dsa.lab.test" -sha256 && \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.crt -days 30 -subj "/CN=rsa-only.lab.test" && \
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ec.key -out ec.crt -days 30 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost"
EXPOSE 8443
