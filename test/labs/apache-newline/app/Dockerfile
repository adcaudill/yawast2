# vulhub's upload page (MIT; httpd/CVE-2017-15715: a blocklist of PHP
# extensions, the stored name from a form field) on the PHP image given,
# whose Apache runs PHP through <FilesMatch \.php$>.
ARG BASE=vulhub/php:5.5-apache
FROM ${BASE}
COPY index.php /var/www/html/
RUN chown www-data:www-data -R /var/www/html
