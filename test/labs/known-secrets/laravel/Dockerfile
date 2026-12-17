# A new Laravel app (the current release) (its welcome page sets XSRF-TOKEN and the session),
# with APP_KEY from the environment.
FROM composer:2 AS app
RUN composer create-project --no-interaction --prefer-dist laravel/laravel /app >/dev/null 2>&1
FROM php:8.4-cli
COPY --from=app /app /app
WORKDIR /app
RUN sed -i 's/^SESSION_DRIVER=.*/SESSION_DRIVER=file/; s/^DB_CONNECTION=.*/DB_CONNECTION=sqlite/' .env && touch database/database.sqlite && chmod -R 777 storage bootstrap/cache database
# artisan serve doesn't hand every variable to its server, and the project
# has a generated key in .env: write APP_KEY there at start.
CMD ["sh", "-c", "sed -i \"s|^APP_KEY=.*|APP_KEY=$APP_KEY|\" .env && exec php artisan serve --host=0.0.0.0 --port=8000"]
