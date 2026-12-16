# One nginx serving an application's four HTTPS hosts, each its own TLS
# configuration (nginx.conf), with a certificate for *.localtest.me (whose
# names resolve to 127.0.0.1).
FROM alpine:3.21 AS cert
RUN apk add --no-cache openssl && \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 30 -subj "/CN=app.localtest.me" \
      -addext "subjectAltName=DNS:*.localtest.me,DNS:localtest.me"
FROM nginx:1.27
COPY --from=cert /key.pem /cert.pem /etc/nginx/
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html /srv/index.html
