# vulhub's Drupal 7 image (MIT) with Drupal 7.32 (the fix) extracted over
# 7.31.
FROM vulhub/drupal:7.31
ADD https://ftp.drupal.org/files/projects/drupal-7.32.tar.gz /tmp/drupal.tar.gz
RUN tar xzf /tmp/drupal.tar.gz -C /var/www/html --strip-components=1 && rm /tmp/drupal.tar.gz \
    && chown -R www-data:www-data /var/www/html
