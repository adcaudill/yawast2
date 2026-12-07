FROM nginx:1.27-alpine
RUN apk add --no-cache openssl && \
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost" -keyout /etc/nginx/key.pem -out /etc/nginx/cert.pem
COPY nginx.conf /etc/nginx/conf.d/default.conf
