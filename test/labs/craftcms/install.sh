#!/bin/sh
# Installs Craft (the database "db", its own) on first start, then runs
# Apache.
set -e
cd /var/www/html
sed -i 's/^CRAFT_DB_SERVER=.*/CRAFT_DB_SERVER=db/; s/^CRAFT_DB_USER=.*/CRAFT_DB_USER=root/; s/^CRAFT_DB_PASSWORD=.*/CRAFT_DB_PASSWORD=root/; s/^CRAFT_DB_DATABASE=.*/CRAFT_DB_DATABASE=craft/; s/^CRAFT_DB_DRIVER=.*/CRAFT_DB_DRIVER=mysql/; s/^CRAFT_DB_PORT=.*/CRAFT_DB_PORT=3306/' .env
until php -r 'new PDO("mysql:host=db;dbname=craft","root","root");' 2>/dev/null; do sleep 2; done
php craft install/check >/dev/null 2>&1 || php craft install --interactive=0 --email=admin@lab.invalid --username=admin \
  --password=lab-admin-password --siteName=Lab --siteUrl=http://localhost/ --language=en-US
chown -R www-data:www-data storage config web/cpresources 2>/dev/null || true
exec docker-php-entrypoint apache2-foreground
