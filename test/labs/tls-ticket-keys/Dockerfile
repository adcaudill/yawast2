# nginx with a self-signed certificate. MODE fixed reads its session ticket
# key from a file, which survives restarts (the key name is the file's
# first 16 bytes); MODE default lets nginx make a new key each start.
FROM alpine:3.21 AS cert
RUN apk add --no-cache openssl && \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 30 -subj "/CN=localhost" && \
    openssl rand 80 > /ticket.key
FROM nginx:1.27
ARG MODE=default
COPY --from=cert /key.pem /cert.pem /ticket.key /etc/nginx/
RUN { echo 'server {'; \
      echo '  listen 8443 ssl;'; \
      echo '  ssl_certificate /etc/nginx/cert.pem; ssl_certificate_key /etc/nginx/key.pem;'; \
      echo '  ssl_protocols TLSv1.2 TLSv1.3;'; \
      echo '  ssl_session_tickets on;'; \
      if [ "$MODE" = fixed ]; then echo '  ssl_session_ticket_key /etc/nginx/ticket.key;'; fi; \
      echo '  location / { return 200 "ok\n"; }'; \
      echo '}'; } > /etc/nginx/conf.d/default.conf
