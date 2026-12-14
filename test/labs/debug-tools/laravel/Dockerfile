FROM composer:2 AS app
WORKDIR /app
RUN composer create-project --no-interaction --prefer-dist laravel/laravel . >/dev/null && \
    composer require --no-interaction barryvdh/laravel-debugbar itsgoingd/clockwork >/dev/null
FROM php:8.5-cli
RUN apt-get update && apt-get install -y --no-install-recommends libsqlite3-dev && rm -rf /var/lib/apt/lists/* && docker-php-ext-install pdo_sqlite
COPY --from=app /app /app
WORKDIR /app
# Debug mode on, as a local .env copied to a server leaves it.
RUN sed -i 's/^APP_DEBUG=.*/APP_DEBUG=true/; s/^APP_ENV=.*/APP_ENV=local/' .env && touch database/database.sqlite && \
    php artisan migrate --force >/dev/null && chown -R www-data storage bootstrap/cache database
CMD ["php", "artisan", "serve", "--host=0.0.0.0", "--port=8000"]
