FROM php:8.4-apache
RUN apt-get update && apt-get install -y --no-install-recommends libxml2-dev && docker-php-ext-install soap && rm -rf /var/lib/apt/lists/*
COPY inventory.wsdl /opt/inventory.wsdl
COPY site/ /var/www/html/
