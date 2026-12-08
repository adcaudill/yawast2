# Password policy lab

Open-source applications that let visitors register, with their own
password rules as installed (or configured stricter), for validating
`auth.password-policy` against NIST SP 800-63B-4: composition rules,
minimum and maximum lengths, refused characters, blocked paste, and security
questions. Almost every one enforces its rules on the server alone, which
is why the check sends registrations to the server (at `--level
intrusive`), spoiled so no account can be made.

| Service | Port | Rules |
|---|---|---|
| gitea-default | 8900 | Gitea 1.24: 8 characters |
| gitea-complex | 8901 | Gitea 1.24, `PASSWORD_COMPLEXITY=lower,upper,digit,spec`, 10 characters |
| keycloak | 8902 | Keycloak 26.4: realm `default` (no policy), realm `strict` (`length(10) and maxLength(20) and upperCase(1) and digits(1) and specialChars(1)`) |
| django | 8903 | Django 5.2 and django-allauth: Django's four default validators (8 characters, not common, not entirely numeric, not like the username) |
| devise | 8904 | Rails 8 and Devise 4.9: 6 to 128 characters |
| joomla | 8905 | Joomla 6.2: 12 characters |
| moodle | 8906 | Moodle 5.0: 8 characters, a digit, a lowercase and an uppercase letter, and a symbol |

## Running it

```sh
docker compose -f test/labs/password-policy/compose.yaml up -d --build
# Registration is off by default in Joomla and Moodle: once they're up,
docker compose -f test/labs/password-policy/compose.yaml exec -T joomla-db sh < test/labs/password-policy/joomla/enable-registration.sh
docker compose -f test/labs/password-policy/compose.yaml exec -T moodle sh < test/labs/password-policy/moodle/enable-signup.sh
python3 test/labs/password-policy/probe.py "$(which yawast)"
docker compose -f test/labs/password-policy/compose.yaml down
```

`probe.py` scans each registration page at `--level intrusive` and compares
the findings with [expected.json](expected.json), then lists every
application's accounts: only the lab's own may be there. It needs Chrome or
Chromium.

## What it showed

| application | found | message |
|---|---|---|
| gitea-default | 8-character minimum (single factor) | |
| gitea-complex | all four types required; 10-character minimum | "Password does not pass complexity requirements: At least one lowercase character, ..." |
| keycloak, default | no minimum (4 characters taken) | |
| keycloak, strict | uppercase, digit, symbol required; 20-character maximum; 10-character minimum | "Invalid password: must contain at least 1 special characters." "Invalid password: maximum length 20." |
| django | refuses a password of digits only; 8-character minimum | "This password is entirely numeric." |
| devise | 6-character minimum | "Password is too short (minimum is 6 characters)" |
| joomla | 12-character minimum | |
| moodle | all four types required; 8-character minimum | "Passwords must have at least 1 digit(s). ..." |

Every rule was enforced by the server alone (Keycloak's default realm
takes 4 characters in the page and the server). No account was made.

- The spoiler is an email address that isn't one (`yw….not-an-email`, the
  field's browser check lifted), with an account name that exists when one
  is known (`--username`, `--login-user`) as well. Every application here
  checks the password's rules with the address, or before it, and refuses
  to make the account. An account name alone isn't safe: Keycloak's
  `admin` exists in the master realm, not in `strict`, and registering it
  there with a valid address made an account (found while building this,
  and why the address is always spoiled where there is one).
- Gitea checks the address's syntax only when it makes the user, after the
  password; Django, Devise, Joomla, Moodle, and Keycloak check everything and
  report all the errors at once.
- Keycloak's registration page is reached from its sign-in page by a link
  tied to the sign-in session: the check follows registration links in the
  browser.
- Moodle's CLI, run as root, leaves caches the web server can't write:
  `enable-signup.sh` gives the data directory back.
- The rules in the page (a `pattern`, a `maxlength`, a script refusing the
  form, blocked paste, security questions) are tested on xenon's
  `password-policy-*` scenarios: none of these applications has any.
