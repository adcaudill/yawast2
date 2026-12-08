#!/bin/sh
# Turns on Moodle's email-based self-registration (off by default), keeping
# its password policy as installed. Run once Moodle is up:
#   docker compose exec -T moodle sh < moodle/enable-signup.sh
cd /bitnami/moodle 2>/dev/null || cd /opt/bitnami/moodle
php admin/cli/cfg.php --name=auth --set=email
php admin/cli/cfg.php --name=registerauth --set=email
php admin/cli/purge_caches.php
# The CLI ran as root: give the web server back its data directory.
chown -R daemon:daemon /bitnami/moodledata
