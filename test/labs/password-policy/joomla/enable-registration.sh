#!/bin/sh
# Turns on Joomla's user registration (off by default), keeping its
# password rules as installed. Run once the site is installed:
#   docker compose exec -T joomla-db sh < joomla/enable-registration.sh
mariadb -ujoomla -plab-joomla joomla -e "UPDATE joom_extensions SET params = JSON_SET(params, '$.allowUserRegistration', '1', '$.useractivation', '1', '$.captcha', '') WHERE element = 'com_users'"
mariadb -ujoomla -plab-joomla joomla -N -e "SELECT JSON_EXTRACT(params, '$.allowUserRegistration', '$.minimum_length', '$.minimum_integers', '$.minimum_symbols', '$.minimum_uppercase') FROM joom_extensions WHERE element = 'com_users'"
