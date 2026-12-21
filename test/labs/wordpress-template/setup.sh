#!/bin/sh
# Installs a lab site with wp-cli, with the Twenty Twelve theme active (it
# has a page-templates directory) and one published page.
set -u
for i in $(seq 1 100); do [ -f /var/www/html/wp-config.php ] && break; sleep 2; done
cd /var/www/html || exit 1
for i in $(seq 1 60); do wp db check >/dev/null 2>&1 && break; sleep 2; done
if wp core is-installed 2>/dev/null; then echo "installed"; exit 0; fi
wp core install --url="$URL" --title="Lab Site" --admin_user=labadmin \
  --admin_password="Lab-admin-pass-1" --admin_email=admin@example.test --skip-email
for try in 1 2 3 4; do
  wp theme install twentytwelve --activate >/dev/null 2>&1 && break
  sleep 10
done
wp post create --post_type=page --post_title="About" --post_status=publish --porcelain
wp theme list --status=active --field=name
