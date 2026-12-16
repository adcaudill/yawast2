# nginx 1.10, the last release with a built-in 1024-bit DH prime used when
# ssl_dhparam isn't set (1.11.0 dropped it), offering DHE suites alone.
FROM alpine:3.21 AS cert
RUN apk add --no-cache openssl && \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 30 -subj "/CN=localhost"
FROM nginx:1.10
COPY --from=cert /key.pem /cert.pem /etc/nginx/
COPY default.conf /etc/nginx/conf.d/default.conf
