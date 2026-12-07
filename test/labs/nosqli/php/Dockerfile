FROM php:8.3-cli
RUN apt-get update && apt-get install -y --no-install-recommends libssl-dev pkg-config && rm -rf /var/lib/apt/lists/* \
    && pecl install mongodb-1.21.0 && docker-php-ext-enable mongodb
WORKDIR /app
COPY index.php .
EXPOSE 8000
CMD ["php", "-S", "0.0.0.0:8000", "index.php"]
