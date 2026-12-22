#!/bin/sh
# Sets up the registration lab: in each app, open sign-up with email
# confirmation, and a site administrator (siteadmin / Siteadmin-pass-12345)
# so the accounts the scan registers are ordinary users. (Gitea makes the
# first account on a new site its administrator, without confirming its
# email.)
set -e
cd "$(dirname "$0")"
wait_for() { until curl -s -o /dev/null "$1"; do sleep 2; done; }

# Gitea: sign-up and confirmation are on in compose.yaml.
wait_for http://127.0.0.1:8998/user/sign_up
docker compose exec -T -u git gitea gitea admin user create --admin --username siteadmin --password Siteadmin-pass-12345 \
  --email siteadmin@lab.test --must-change-password=false >/dev/null 2>&1 || true
echo "gitea:     http://127.0.0.1:8998/  sign-up, email confirmation, passwords of 14+ with all four kinds"

# BookStack: registration with email confirmation, new users as viewers.
wait_for http://127.0.0.1:9016/login
docker compose exec -T mariadb mariadb -ulab -plab-only-db bookstack -e "
  REPLACE INTO settings (setting_key, value, type, created_at, updated_at) VALUES
  ('registration-enabled', 'true', 'string', NOW(), NOW()),
  ('registration-confirmation', 'true', 'string', NOW(), NOW()),
  ('registration-role', (SELECT id FROM roles WHERE system_name = '' AND display_name = 'Viewer'), 'string', NOW(), NOW());"
docker compose exec -T bookstack php /app/www/artisan bookstack:create-admin --email siteadmin@lab.test --name "Site Admin" \
  --password Siteadmin-pass-12345 >/dev/null 2>&1 || true
docker compose exec -T bookstack php /app/www/artisan cache:clear >/dev/null 2>&1 || true
echo "bookstack: http://127.0.0.1:9016/  sign-up, email confirmation"

# Redmine: self-registration activated by email; passwords of 16 or more,
# with all four kinds of character; two-factor authentication optional.
wait_for http://127.0.0.1:9017/
docker compose exec -T -e SECRET_KEY_BASE=lab-only-secret-key-base-8f3a0c1e5b7d9f2a4c6e8b0d2f4a6c8e redmine bin/rails runner -e production '
  Setting.self_registration = "1"; Setting.password_min_length = "16"
  Setting.password_required_char_classes = ["uppercase", "lowercase", "digits", "special_chars"]; Setting.twofa = "1"; Setting.mail_from = "redmine@lab.test"; Setting.host_name = "127.0.0.1:9017"
  a = User.find_by_login("admin"); a.password = a.password_confirmation = "Siteadmin-pass-12345"; a.must_change_passwd = false; a.save!' 
echo "redmine:   http://127.0.0.1:9017/  sign-up, activation by email (admin / Siteadmin-pass-12345)"

# WordPress: anyone can register, as a subscriber; WordPress emails a link
# to set the password. The Two Factor plugin offers an authenticator app.
wait_for http://127.0.0.1:9018/
docker compose exec -T wpcli sh -c 'wp core is-installed 2>/dev/null || wp core install --url=http://127.0.0.1:9018 --title="Register Lab" \
  --admin_user=siteadmin --admin_password=Siteadmin-pass-12345 --admin_email=siteadmin@lab.test --skip-email >/dev/null;
  wp option update users_can_register 1 >/dev/null; wp option update default_role subscriber >/dev/null
  wp plugin is-installed two-factor || wp plugin install two-factor --version=0.14.1 >/dev/null  # the last for WordPress 6.8
  wp plugin activate two-factor >/dev/null'
echo "wordpress: http://127.0.0.1:9018/  sign-up, an emailed link sets the password"

# Joomla: registration with self-activation by email, passwords of 12 or
# more with two symbols, capitals, and digits; its mail by SMTP.
wait_for http://127.0.0.1:9019/
docker compose exec -T joomla sh -c "sed -i \
  -e \"s/public \\\$mailer = .*/public \\\$mailer = 'smtp';/\" \
  -e \"s/public \\\$smtphost = .*/public \\\$smtphost = 'mail';/\" \
  -e \"s/public \\\$smtpport = .*/public \\\$smtpport = 1025;/\" configuration.php"
docker compose exec -T mariadb mariadb -ulab -plab-only-db joomla -e "
  UPDATE jl_extensions SET params = JSON_SET(params, '$.allowUserRegistration', '1', '$.useractivation', '1', '$.sendpassword', '0',
    '$.minimum_length', '12', '$.minimum_symbols', '2', '$.minimum_uppercase', '2', '$.minimum_integers', '2')
  WHERE element = 'com_users' AND type = 'component';"
# Its welcome tour starts on an administrator's first visits and sends the
# browser back to the dashboard from any page: off.
docker compose exec -T mariadb mariadb -ulab -plab-only-db joomla -e "
  UPDATE jl_extensions SET enabled = 0 WHERE element = 'guidedtours' AND folder = 'system' AND type = 'plugin';"
echo "joomla:    http://127.0.0.1:9019/  sign-up, activation by email"

# Keycloak: account deletion from the account console (off by default):
# the Delete Account required action, and its role for every user; and a
# user of the lab realm, labuser, for scans that sign in (the admin is the
# master realm's).
wait_for http://127.0.0.1:9022/realms/lab/
docker compose exec -T keycloak sh -c '/opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:9022 --realm master \
    --user siteadmin --password Siteadmin-pass-12345 >/dev/null 2>&1 &&
  /opt/keycloak/bin/kcadm.sh update authentication/required-actions/delete_account -r lab -s enabled=true &&
  /opt/keycloak/bin/kcadm.sh add-roles -r lab --rname default-roles-lab --cclientid account --rolename delete-account
  /opt/keycloak/bin/kcadm.sh create users -r lab -s username=labuser -s email=labuser@lab.test -s emailVerified=true \
    -s enabled=true -s firstName=Lab -s lastName=User >/dev/null 2>&1 &&
    /opt/keycloak/bin/kcadm.sh set-password -r lab --username labuser --new-password Labuser-pass-12345' || true
echo "keycloak:  http://127.0.0.1:9022/realms/lab/account/  sign-up, email verification, self-service deletion (labuser / Labuser-pass-12345)"

# Mattermost: open sign-up with email verification (compose.yaml); its
# administrator and a team, through mmctl's local mode.
wait_for http://127.0.0.1:9023/api/v4/system/ping
until docker compose exec -T mattermost mmctl --local system status >/dev/null 2>&1; do sleep 2; done
docker compose exec -T mattermost mmctl --local user create --email siteadmin@lab.test --username siteadmin \
  --password Siteadmin-pass-12345 --system-admin --email-verified >/dev/null 2>&1 || true
docker compose exec -T mattermost mmctl --local team create --name lab --display-name Lab >/dev/null 2>&1 || true
# The administrator in the team, so it lands in a channel, not onboarding.
docker compose exec -T mattermost mmctl --local team users add lab siteadmin >/dev/null 2>&1 || true
echo "mattermost: http://127.0.0.1:9023/  sign-up, email verification (siteadmin / Siteadmin-pass-12345)"

# Wiki.js: its first-run setup (the administrator is siteadmin@lab.test),
# then, through its GraphQL API, mail by SMTP and self-registration, which
# emails a verification link.
wait_for http://127.0.0.1:9024/
if curl -s http://127.0.0.1:9024/ | grep -q 'Wiki.js Setup'; then
  curl -s -X POST -H 'Content-Type: application/json' -o /dev/null http://127.0.0.1:9024/finalize \
    -d '{"adminEmail":"siteadmin@lab.test","adminPassword":"Siteadmin-pass-12345","adminPasswordConfirm":"Siteadmin-pass-12345","siteUrl":"http://127.0.0.1:9024","telemetry":false}'
  # It restarts: wait for the wiki, not the setup page.
  until curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9024/login | grep -q 200; do sleep 2; done
fi
gql() { curl -s -X POST -H 'Content-Type: application/json' ${2:+-H "Authorization: Bearer $2"} http://127.0.0.1:9024/graphql -d "{\"query\": $1}"; }
jwt=$(gql '"mutation { authentication { login(username: \"siteadmin@lab.test\", password: \"Siteadmin-pass-12345\", strategy: \"local\") { jwt } } }"' |
  sed -n 's/.*"jwt":"\([^"]*\)".*/\1/p')
gql '"mutation { mail { updateConfig(senderName: \"Wiki.js\", senderEmail: \"wiki@lab.test\", host: \"mail\", port: 1025, name: \"wiki\", secure: false, verifySSL: false, user: \"\", pass: \"\", useDKIM: false, dkimDomainName: \"\", dkimKeySelector: \"\", dkimPrivateKey: \"\") { responseResult { succeeded } } } }"' "$jwt" >/dev/null
gql '"mutation { authentication { updateStrategies(strategies: [{key: \"local\", strategyKey: \"local\", displayName: \"Local\", order: 0, isEnabled: true, config: [], selfRegistration: true, domainWhitelist: [], autoEnrollGroups: [2]}]) { responseResult { succeeded } } } }"' "$jwt" >/dev/null
echo "wikijs:    http://127.0.0.1:9024/  sign-up, email verification (siteadmin@lab.test / Siteadmin-pass-12345)"

# Nextcloud (installed by the image with its administrator): the
# Registration app, an address first and an emailed link, then a username
# and password; mail by SMTP.
until docker compose exec -T -u www-data nextcloud php occ status 2>/dev/null | grep -q 'installed: true'; do sleep 3; done
docker compose exec -T -u www-data nextcloud sh -c 'php occ app:install registration >/dev/null 2>&1 || php occ app:enable registration >/dev/null;
  php occ config:app:set registration admin_approval_required --value=no >/dev/null
  php occ config:app:set registration email_is_optional --value=no >/dev/null
  php occ config:system:set mail_smtpmode --value=smtp >/dev/null
  php occ config:system:set mail_smtphost --value=mail >/dev/null
  php occ config:system:set mail_smtpport --value=1025 --type=integer >/dev/null
  php occ config:system:set mail_from_address --value=nextcloud >/dev/null
  php occ config:system:set mail_domain --value=lab.test >/dev/null
  # Its brute-force protection slows every request from an address that
  # sent wrong passwords; the scans send them on purpose, from one address.
  php occ config:system:set auth.bruteforce.protection.enabled --value=false --type=boolean >/dev/null'
echo "nextcloud: http://127.0.0.1:9025/  sign-up (the Registration app), email verification (siteadmin / Siteadmin-pass-12345)"

# OpenProject (seeded with its administrator, admin / Siteadmin-pass-12345):
# self-registration, activated by an emailed link.
until curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9026/login | grep -q 200; do sleep 5; done
docker compose exec -T openproject bash -c "cd /app && bundle exec rails runner 'Setting.self_registration = 1'" >/dev/null 2>&1
echo "openproject: http://127.0.0.1:9026/  sign-up, activation by email (admin / Siteadmin-pass-12345)"

# Paperless-ngx: sign-up and verification are set in compose.yaml; its
# administrator is made from the environment.
wait_for http://127.0.0.1:9027/accounts/signup/
echo "paperless: http://127.0.0.1:9027/  sign-up (django-allauth), email verification (siteadmin / Siteadmin-pass-12345)"

# Flarum (installed by the image with an administrator named flarum):
# renamed siteadmin, with the lab's password, and mail by SMTP. Flarum
# always asks a new account to confirm its address.
wait_for http://127.0.0.1:9028/
hash=$(docker compose exec -T flarum php -r 'echo password_hash("Siteadmin-pass-12345", PASSWORD_BCRYPT);')
docker compose exec -T mariadb mariadb -ulab -plab-only-db flarum -e "
  UPDATE users SET username = 'siteadmin', email = 'siteadmin@lab.test', password = '$hash' WHERE id = 1;
  REPLACE INTO settings (\`key\`, value) VALUES ('mail_driver', 'smtp'), ('mail_host', 'mail'), ('mail_port', '1025'),
    ('mail_encryption', ''), ('mail_username', ''), ('mail_password', ''), ('mail_from', 'flarum@lab.test');"
docker compose exec -T flarum sh -c 'cd /opt/flarum && php flarum cache:clear' >/dev/null 2>&1
echo "flarum:    http://127.0.0.1:9028/  sign-up, email confirmation (siteadmin / Siteadmin-pass-12345)"
