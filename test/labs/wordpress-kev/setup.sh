#!/bin/sh
# Installs a lab site with wp-cli, and the plugins named in $PLUGINS
# (slug.version, or a bare slug for the current release), from
# wordpress.org's zips.
set -u
for i in $(seq 1 100); do [ -f /var/www/html/wp-config.php ] && break; sleep 2; done
cd /var/www/html || exit 1
for i in $(seq 1 60); do wp db check >/dev/null 2>&1 && break; sleep 2; done
if wp core is-installed 2>/dev/null; then echo "installed"; exit 0; fi
wp core install --url="$URL" --title="Lab Site" --admin_user=labadmin \
  --admin_password="Lab-admin-pass-1" --admin_email=admin@example.test --skip-email
for p in $PLUGINS; do
  # Downloads from wordpress.org fail now and then: tried a few times.
  for try in 1 2 3 4; do
    # File Manager 6.0's zip on wordpress.org holds the plugin's own zip
    # (wp-file-manager-6.O.zip), as it was published: unwrapped first.
    zip="https://downloads.wordpress.org/plugin/$p.zip"
    if [ "$p" = "wp-file-manager.6.0" ]; then
      rm -rf /tmp/fm && mkdir -p /tmp/fm && curl -sfL -o /tmp/fm/outer.zip "$zip" \
        && (cd /tmp/fm && unzip -q -o outer.zip) && zip=/tmp/fm/wp-file-manager/wp-file-manager-6.O.zip
    fi
    wp plugin install "$zip" --activate >/dev/null 2>&1 && break
    [ "$try" = 4 ] && echo "$p not installed"
    sleep 10
  done
done
wp plugin list --fields=name,status,version
