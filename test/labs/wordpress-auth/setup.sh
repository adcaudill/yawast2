#!/bin/sh
# Installs the lab site with wp-cli: WordPress 5.4.2, plugins at releases
# with known vulnerabilities (README.md), and pages that use them.
set -u
for i in $(seq 1 100); do [ -f /var/www/html/wp-config.php ] && break; sleep 2; done
cd /var/www/html || exit 1
if wp core is-installed 2>/dev/null; then echo "installed"; exit 0; fi
wp core install --url="http://127.0.0.1:8981" --title="Lab Blog" --admin_user=labadmin \
  --admin_password="Lab-admin-pass-1" --admin_email=admin@example.test --skip-email
wp user create jdoe jdoe@example.test --role=author --display_name="Jane Doe" --user_pass="Lab-author-pass-1"
wp rewrite structure '/%postname%/' --hard 2>/dev/null
wp option update comment_registration 0
wp option update comment_moderation 0

# plugin slug and the release to install.
PLUGINS="wp-statistics:13.0.7 wp-google-maps:7.11.17 photo-gallery:1.5.68 contact-form-7:5.3.1 loginizer:1.6.3
duplicator:1.3.26 wpdiscuz:7.0.4"
# Downloads from wordpress.org fail now and then: each is tried a few times.
for p in $PLUGINS; do
  for try in 1 2 3 4; do
    wp plugin install "${p%%:*}" --version="${p#*:}" >/dev/null 2>&1 && break
    [ "$try" = 4 ] && echo "plugin $p not installed"
    sleep 10
  done
done
# Activated once all are installed; wpdiscuz's activation fails until the
# site has settled, so each is tried a few times.
for p in $PLUGINS; do
  for try in 1 2 3 4 5 6; do
    wp plugin activate "${p%%:*}" >/dev/null 2>&1 && break
    [ "$try" = 6 ] && echo "plugin $p not activated"
    sleep 5
  done
done
wp plugin list --fields=name,version,status

author=$(wp user get jdoe --field=ID)
wp post create --post_author="$author" --post_status=publish --post_title="A post by Jane" \
  --post_content="Lab content, with comments open."
form=$(wp post list --post_type=wpcf7_contact_form --field=ID --posts_per_page=1)
wp post create --post_type=page --post_status=publish --post_title="Contact" \
  --post_content="[contact-form-7 id=\"$form\" title=\"Contact form 1\"]"
wp post create --post_type=page --post_status=publish --post_title="Find us" --post_content="[wpgmza id=\"1\"]"
# A marker on the map: its markers endpoint answers with rows.
wp db query "INSERT INTO wp_wpgmza (map_id,address,description,pic,link,icon,lat,lng,anim,title,infoopen,category,approved,retina,type,did,other_data,latlng)
  VALUES (1,'London','The office','','','','51.5','-0.12','0','Office','0','',1,0,0,'','',POINT(51.5,-0.12))"
echo done
