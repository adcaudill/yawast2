# An application's files under /srv/app, served by nginx with the
# configuration in CONF (see compose.yaml).
FROM nginx:1.31
ARG CONF=vulnerable
# The stylesheet's URL on the home page.
ARG CSS=/static/css/app.css
RUN mkdir -p /srv/app/static/css /srv/app/media/img /srv/www \
 && printf 'body { color: #333; } /* app.css */\n' > /srv/app/static/css/app.css \
 && printf 'DATABASE_URL=postgres://app:not-a-real-password@db/app\n' > /srv/app/.env \
 && printf 'SECRET_KEY = "lab-not-a-secret"\n' > /srv/app/settings.py \
 && head -c 2048 /dev/urandom > /srv/app/media/img/logo.png \
 && mkdir -p /srv/app/zx-build-7/css && printf "body { color: #111; } /* build */\\n" > /srv/app/zx-build-7/css/app.css \
 && printf '<html><head><link rel="stylesheet" href="%s"></head><body><h1>App</h1><img src="/media/img/logo.png"></body></html>' "$CSS" > /srv/www/index.html
COPY $CONF.conf /etc/nginx/conf.d/default.conf
