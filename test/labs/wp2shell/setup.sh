#!/bin/sh
# Installs each lab site with wp-cli (default content: one published post),
# leaving installed sites as they are. Core auto-updates are off: the
# vulnerable sites must stay vulnerable.
set -u
site() { # dir, db, port, permalinks (pretty|plain)
  dir=/sites/$1
  for i in $(seq 1 100); do [ -f "$dir/wp-config.php" ] && break; sleep 2; done
  cd "$dir" || exit 1
  export WORDPRESS_DB_NAME=$2
  if ! wp core is-installed 2>/dev/null; then
    wp core install --url="http://127.0.0.1:$3" --title="wp2shell lab $1" --admin_user=labadmin \
      --admin_password="lab-only-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
      --admin_email=admin@example.test --skip-email
    wp config set AUTOMATIC_UPDATER_DISABLED true --raw
    [ "$4" = pretty ] && wp rewrite structure '/%postname%/' --hard
  fi
  echo "$1: $(wp core version)"
}
site wp701 wp701 8991 pretty
site wp701plain wp701plain 8992 plain
site wp694 wp694 8993 pretty
site wp702 wp702 8994 pretty
site wp695 wp695 8995 pretty
[ "$(cd /sites/wp695 && WORDPRESS_DB_NAME=wp695 wp core version)" = 6.9.5 ] || \
  (cd /sites/wp695 && WORDPRESS_DB_NAME=wp695 wp core update --version=6.9.5 && echo "wp695: updated to 6.9.5")
site wp683 wp683 8996 pretty
hide() { # no version anywhere: the mu-plugin, and readme.html gone
  mkdir -p /sites/$1/wp-content/mu-plugins && cp /mu-plugins/hide-version.php /sites/$1/wp-content/mu-plugins/
  rm -f /sites/$1/readme.html
  # core styles one by one (load-styles.php adds ver= past the filters)
  (cd /sites/$1 && WORDPRESS_DB_NAME=$1 wp config set CONCATENATE_SCRIPTS false --raw >/dev/null)
}
site wp701hidden wp701hidden 8997 pretty; hide wp701hidden
site wp683hidden wp683hidden 8998 pretty; hide wp683hidden
site wp701empty wp701empty 8999 pretty
(cd /sites/wp701empty && WORDPRESS_DB_NAME=wp701empty wp post list --post_status=publish --post_type=post --format=ids | xargs -r wp post update --post_status=draft >/dev/null 2>&1; \
 WORDPRESS_DB_NAME=wp701empty wp post list --post_status=publish --post_type=post --format=count | sed 's/^/wp701empty published posts: /')
echo done
