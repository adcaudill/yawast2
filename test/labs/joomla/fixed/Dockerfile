# vulhub's Joomla image (MIT), which installs the site on first start, with
# Joomla 4.2.8 (the fix) in place of 4.2.7.
FROM vulhub/joomla:4.2.7
RUN rm -rf /var/www/html/* /var/www/html/.htaccess \
    && curl -o /tmp/joomla.zip -sSL https://github.com/joomla/joomla-cms/releases/download/4.2.8/Joomla_4.2.8-Stable-Full_Package.zip \
    && unzip -q /tmp/joomla.zip -d /var/www/html \
    && rm /tmp/joomla.zip \
    && cp /var/www/html/htaccess.txt /var/www/html/.htaccess \
    && chown -R www-data:www-data /var/www/html
