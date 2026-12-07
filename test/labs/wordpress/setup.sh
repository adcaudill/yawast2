#!/bin/sh
# Installs each lab site with wp-cli. Idempotent: an installed site is left
# as it is.
set -u
# The popular plugins apps.wordpress requests files of (its list comes from
# yawast-ng); installed on the current site, at their current versions.
PLUGINS="akismet contact-form-7 wordpress-seo jetpack duplicate-post wpforms-lite wp-google-maps wp-super-cache
mailchimp-for-wp regenerate-thumbnails advanced-custom-fields redirection ninja-forms so-widgets-bundle
wp-fastest-cache duplicate-page better-wp-security all-in-one-wp-security-and-firewall related-posts
wpcontentguard simple-social-icons"

site() { # name, port, path, db
  dir=/sites/$1$3
  for i in $(seq 1 100); do [ -f "$dir/wp-config.php" ] && break; sleep 2; done
  cd "$dir" || exit 1
  export WORDPRESS_DB_NAME=$4
  if wp core is-installed 2>/dev/null; then echo "$1: installed"; return; fi
  wp core install --url="http://127.0.0.1:$2$3" --title="Lab $1" --admin_user=labadmin \
    --admin_password="lab-only-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
    --admin_email=admin@example.test --skip-email
  wp user create jdoe jdoe@example.test --role=author --display_name="Jane Doe" --user_pass="lab-only-$$"
  wp post create --post_author="$(wp user get jdoe --field=ID)" --post_status=publish --post_title="A post by Jane" \
    --post_content="Lab content."
  echo "$1: installed"
}

site current 8971 "" wp_current
wp --path=/sites/current rewrite structure '/%postname%/' --hard 2>/dev/null
for p in $PLUGINS; do wp --path=/sites/current plugin install "$p" >/dev/null 2>&1 || echo "current: plugin $p not installed"; done

site old 8972 /blog wp_old
for p in $PLUGINS; do wp --path=/sites/old/blog plugin install "$p" >/dev/null 2>&1 || echo "old: plugin $p not installed"; done

site hardened 8973 "" wp_hardened
wp --path=/sites/hardened rewrite structure '/%postname%/' --hard 2>/dev/null
mkdir -p /sites/hardened/wp-content/mu-plugins && cp /mu-plugins/lab-hardening.php /sites/hardened/wp-content/mu-plugins/
rm -f /sites/hardened/readme.html /sites/hardened/license.txt
echo done
