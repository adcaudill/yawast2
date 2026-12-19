#!/bin/sh
# Installs a lab site with wp-cli ($URL) and the plugins given ($PLUGINS:
# slug.version, space-separated, from wordpress.org's release zips), and
# sets pretty permalinks; Really Simple Security's two-factor
# authentication (login protection) is turned on.
set -u
for i in $(seq 1 100); do [ -f /var/www/html/wp-config.php ] && break; sleep 2; done
cd /var/www/html || exit 1
for i in $(seq 1 60); do wp db check >/dev/null 2>&1 && break; sleep 2; done
if wp core is-installed 2>/dev/null; then echo "installed"; exit 0; fi
wp core install --url="$URL" --title="Lab Store" --admin_user=labadmin \
  --admin_password="Lab-admin-pass-1" --admin_email=admin@example.test --skip-email
wp rewrite structure '/%postname%/' --hard >/dev/null 2>&1
for p in $PLUGINS; do
  # Downloads from wordpress.org fail now and then: tried a few times.
  for try in 1 2 3 4; do
    wp plugin install "https://downloads.wordpress.org/plugin/$p.zip" --activate >/dev/null 2>&1 && break
    [ "$try" = 4 ] && echo "$p not installed"
    sleep 10
  done
done
wp eval 'if (function_exists("rsssl_update_option")) rsssl_update_option("login_protection_enabled", 1);' >/dev/null 2>&1
wp plugin list --fields=name,status,version
