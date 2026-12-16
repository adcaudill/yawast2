# nginx with a self-signed RSA certificate; the TLS settings come from
# /etc/nginx/tls.conf, which compose.yaml provides.
FROM alpine:3.21 AS cert
RUN apk add --no-cache openssl && \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 30 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
FROM nginx:1.27
COPY --from=cert /key.pem /cert.pem /etc/nginx/
COPY site.conf /etc/nginx/conf.d/default.conf
