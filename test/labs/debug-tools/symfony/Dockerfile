FROM composer:2 AS app
WORKDIR /app
RUN composer create-project --no-interaction symfony/skeleton . >/dev/null && \
    composer require --no-interaction symfony/twig-bundle >/dev/null && \
    composer require --no-interaction --dev symfony/profiler-pack >/dev/null
COPY HomeController.php src/Controller/HomeController.php
FROM php:8.5-cli
COPY --from=app /app /app
WORKDIR /app
ENV APP_ENV=dev APP_DEBUG=1
CMD ["php", "-S", "0.0.0.0:8000", "-t", "public"]
