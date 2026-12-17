# A new Symfony app (the current skeleton) in prod mode, with fragments
# on or off (FRAGMENTS) and APP_SECRET from the environment.
FROM composer:2 AS app
RUN composer create-project --no-interaction symfony/skeleton /app >/dev/null 2>&1 && cd /app && composer require -q --no-interaction symfony/twig-bundle >/dev/null 2>&1
FROM php:8.4-cli
COPY --from=app /app /app
WORKDIR /app
ARG FRAGMENTS=true
RUN printf 'framework:\n    fragments: %s\n' "$FRAGMENTS" > config/packages/zz_fragments.yaml && chmod -R 777 var
ENV APP_ENV=prod
# APP_SECRET into .env.local at start, so Symfony's Dotenv sees it whatever
# the server passes on.
CMD ["sh", "-c", "printf 'APP_SECRET=%s\\n' \"$APP_SECRET\" > .env.local && php bin/console cache:clear -q && exec php -S 0.0.0.0:8000 -t public"]
