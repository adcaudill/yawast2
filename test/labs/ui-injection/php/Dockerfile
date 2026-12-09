FROM php:8.3-apache
COPY . /var/www/html/
RUN printf 'RewriteEngine On\nRewriteRule ^handbook/js/handbook.js$ handbook-js.php [L]\nRewriteRule ^handbook/$ handbook.php [L]\nRewriteRule ^(theme|banner|print|story|signin)$ $1.php [L]\n' > /var/www/html/.htaccess && a2enmod rewrite >/dev/null && sed -i 's/AllowOverride None/AllowOverride All/' /etc/apache2/apache2.conf
