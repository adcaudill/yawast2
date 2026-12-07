FROM php:8.3-cli
RUN apt-get update && apt-get install -y --no-install-recommends libxslt1-dev && rm -rf /var/lib/apt/lists/* \
    && docker-php-ext-install xsl
WORKDIR /app
COPY index.php .
EXPOSE 8000
CMD ["php", "-S", "0.0.0.0:8000", "index.php"]
