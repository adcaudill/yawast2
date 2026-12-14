FROM nginx:1.27-alpine
RUN apk add --no-cache openssl && openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" \
    -keyout /etc/nginx/lab.key -out /etc/nginx/lab.crt 2>/dev/null
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY site /srv/site
