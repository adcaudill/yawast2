# OpenSSL 3.5 test servers for the client simulation (tls.clients): each
# configuration lets some clients in and keeps others out. -www answers
# with the negotiated protocol and suite, which validate.sh reads.
FROM debian:trixie-slim
RUN apt-get -qq update && apt-get -qq install -y openssl >/dev/null && rm -rf /var/lib/apt/lists/* && \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /rsa.key -out /rsa.crt -days 30 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost" 2>/dev/null && \
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /ec.key -out /ec.crt -days 30 \
      -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null
EXPOSE 8443
