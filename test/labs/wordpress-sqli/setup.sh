#!/bin/sh
# Installs a lab site with wp-cli ($URL) and the plugins given ($PLUGINS:
# slug.version, space-separated, from wordpress.org's release zips), turns
# WP Fastest Cache's cache on, sets pretty permalinks, and adds two
# LearnPress courses where LearnPress is installed.
set -u
for i in $(seq 1 100); do [ -f /var/www/html/wp-config.php ] && break; sleep 2; done
cd /var/www/html || exit 1
for i in $(seq 1 60); do wp db check >/dev/null 2>&1 && break; sleep 2; done
if wp core is-installed 2>/dev/null; then echo "installed"; exit 0; fi
wp core install --url="$URL" --title="Lab School" --admin_user=labadmin \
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
wp option update WpFastestCache '{"wpFastestCacheStatus":"on"}' >/dev/null 2>&1
# Two LearnPress courses, where it's installed: its injections are in the
# course queries, which need rows to sleep on.
if wp plugin is-active learnpress 2>/dev/null; then
  for n in 1 2; do
    wp post create --post_type=lp_course --post_status=publish --post_title="Lab course $n" >/dev/null 2>&1
  done
fi
wp plugin list --fields=name,status,version
