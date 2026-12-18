#!/bin/bash
# vulhub's Cacti entrypoint (MIT): loads the schema once, and here also
# turns guest access on. $DB and $DBNAME name the database.
DB=${DB:-db}; DBNAME=${DBNAME:-cacti}
set -ex

wait-for-it "$DB":3306 -t 300 -- echo "database is connected"
if [[ ! $(mysql --host="$DB" --user=root --password=root "$DBNAME" -e "show tables") =~ "automation_devices" ]]; then
    mysql --host="$DB" --user=root --password=root "$DBNAME" < /var/www/html/cacti.sql
    mysql --host="$DB" --user=root --password=root "$DBNAME" -e "UPDATE user_auth SET must_change_password='' WHERE username = 'admin'"
    mysql --host="$DB" --user=root --password=root "$DBNAME" -e "SET GLOBAL time_zone = 'UTC'"
    # Guest access, which CVE-2023-39361 is reached through: the built-in
    # guest user, enabled, as the guest account.
    mysql --host="$DB" --user=root --password=root "$DBNAME" -e "UPDATE user_auth SET enabled='on' WHERE username = 'guest'; REPLACE INTO settings (name, value) VALUES ('guest_user', 'guest')"
    # The install wizard counts as done: the schema at this release.
    mysql --host="$DB" --user=root --password=root "$DBNAME" -e "UPDATE version SET cacti = '$(cat /var/www/html/include/cacti_version)'"
    # One graph on the Default Tree (graph.sql): the filter only applies to
    # listed graphs, and a real Cacti has some.
    mysql --host="$DB" --user=root --password=root "$DBNAME" < /graph.sql
fi

# first arg is `-f` or `--some-option`
if [ "${1#-}" != "$1" ]; then
	set -- apache2-foreground "$@"
fi

exec "$@"
