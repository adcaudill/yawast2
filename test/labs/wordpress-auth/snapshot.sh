#!/bin/sh
# Prints the site's state, to compare before and after a scan: what a scan
# changed (posts trashed, plugins deactivated or updated, users, options).
docker compose -f "$(dirname "$0")/compose.yaml" run --rm -T --entrypoint sh setup -c '
cd /var/www/html
echo "## core"; wp core version
echo "## plugins"; wp plugin list --fields=name,version,status
echo "## users"; wp user list --fields=user_login,roles,user_email
echo "## posts"; wp post list --post_type=post,page --post_status=any --fields=ID,post_type,post_status,post_title
echo "## comments"; wp comment list --fields=comment_ID,comment_approved,comment_author --number=50
echo "## options"; for o in blogname siteurl home users_can_register default_role comment_registration admin_email; do printf "%s=%s\n" $o "$(wp option get $o)"; done
echo "## uploads"; find wp-content/uploads -type f 2>/dev/null | sort | head -50
' 2>/dev/null
