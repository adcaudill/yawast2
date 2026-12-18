# vulhub's Joomla image (MIT), which installs the site on first start, with
# Joomla 3.7.1 (the fix) in place of 3.7.0.
FROM vulhub/joomla:3.7.0
RUN rm -rf /var/www/html/* /var/www/html/.htaccess \
    && curl -o /tmp/joomla.zip -sSL https://github.com/joomla/joomla-cms/releases/download/3.7.1/Joomla_3.7.1-Stable-Full_Package.zip \
    && unzip -q /tmp/joomla.zip -d /var/www/html \
    && rm /tmp/joomla.zip \
    && chown -R www-data:www-data /var/www/html
