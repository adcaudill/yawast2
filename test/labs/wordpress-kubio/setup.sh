#!/bin/sh
# Installs a lab site with wp-cli, and Kubio at the release given ($URL,
# $KUBIO). Kubio is closed on wordpress.org, but its release zips remain.
set -u
for i in $(seq 1 100); do [ -f /var/www/html/wp-config.php ] && break; sleep 2; done
cd /var/www/html || exit 1
for i in $(seq 1 60); do wp db check >/dev/null 2>&1 && break; sleep 2; done
if wp core is-installed 2>/dev/null; then echo "installed"; exit 0; fi
wp core install --url="$URL" --title="Lab Shop" --admin_user=labadmin \
  --admin_password="Lab-admin-pass-1" --admin_email=admin@example.test --skip-email
# Downloads from wordpress.org fail now and then: tried a few times.
for try in 1 2 3 4; do
  wp plugin install "https://downloads.wordpress.org/plugin/kubio.$KUBIO.zip" --activate >/dev/null 2>&1 && break
  [ "$try" = 4 ] && echo "kubio $KUBIO not installed"
  sleep 10
done
wp plugin list --fields=name,status,version
