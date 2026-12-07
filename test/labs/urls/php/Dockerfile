FROM php:8.4-apache
# Production settings: errors logged, not shown.
RUN cp /usr/local/etc/php/php.ini-production /usr/local/etc/php/php.ini
COPY trans-sid.conf /etc/apache2/conf-enabled/trans-sid.conf
COPY site/ /var/www/html/
