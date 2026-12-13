#!/bin/sh
# Sets up the mail lab's WordPress: installed, with Contact Form 7 and its
# default form on a "Contact" page.
set -e
cd "$(dirname "$0")"
until curl -s -o /dev/null http://127.0.0.1:9021/; do sleep 2; done
docker compose exec -T wpcli sh -c '
  wp core is-installed 2>/dev/null || wp core install --url=http://127.0.0.1:9021 --title="Mail Lab" \
    --admin_user=siteadmin --admin_password=Siteadmin-pass-12345 --admin_email=siteadmin@lab.test --skip-email >/dev/null
  wp plugin is-installed contact-form-7 || wp plugin install contact-form-7 --version=6.1.1 >/dev/null  # the last for WordPress 6.8
  wp plugin activate contact-form-7 >/dev/null
  wp rewrite structure "/%postname%/" >/dev/null
  id=$(wp post list --post_type=wpcf7_contact_form --field=ID --posts_per_page=1)
  page=$(wp post list --post_type=page --name=contact --field=ID)
  [ -n "$page" ] || page=$(wp post create --post_type=page --post_title=Contact --post_name=contact --post_status=publish --porcelain)
  wp post update "$page" --post_content="[contact-form-7 id=\"$id\"]" >/dev/null'
echo "wordpress: http://127.0.0.1:9021/contact/ (Contact Form 7)"
echo "php:       http://127.0.0.1:9020/contact.php (vulnerable), /safe-contact.php"
