# Registration: accounts the scan makes, confirmed by email

Five apps with open sign-up, each its own way, send their mail to
[Mailpit](https://github.com/axllent/mailpit). Mailpit's POP3 serves every
message it receives, so plus-addresses (`scan+<tag>@lab.test`) reach the
scan's mailbox.

| App | Port | Sign-up form | Password rules | Confirmation |
|---|---|---|---|---|
| Gitea 1.24 | 8998 | username, email, password twice | 14 or more, all four kinds of character | a link |
| BookStack 24.12 | 9016 | name, email, password, and a honeypot field | 8 or more | a link to a page with a button |
| Redmine 6.0 | 9017 | login, password twice, first and last name, email, language | 16 or more, all four kinds | an activation link |
| WordPress 6.8 | 9018 | username and email, no password | (WordPress suggests one) | a link to set the password, a suggested one filled in |
| Joomla 5.3 | 9019 | name, username, password twice, email twice | 12 or more, two symbols, two capitals, two digits | an activation link |

```sh
docker compose -f test/labs/register/compose.yaml up -d
test/labs/register/setup.sh   # sign-up and rules in each app, and a site administrator
cat > register.yaml <<'YAML'
target: http://127.0.0.1:8998/     # or 9016, 9017, 9018, 9019
auth:
  inbox:
    address: scan@lab.test
    pop3: {host: 127.0.0.1, port: 1110, user: scan, password: Scan-mail-12345, tls: none}
  register: {count: 2}
YAML
yawast scan --config register.yaml --checks auth.login
docker compose -f test/labs/register/compose.yaml down -v
```

Mailpit's web view is at http://127.0.0.1:8026/. Each app's administrator
is `siteadmin` / `Siteadmin-pass-12345` (Redmine's is `admin`).

## Results

The scan registered two accounts on each app, followed each emailed link,
and signed in with each account. The first account became the scan's
session. Each app's form needed something of its own:

- **Gitea:** the form as given. Gitea makes the first account on a new
  site its administrator, activated without confirming its email.
  `setup.sh` creates one first, so registered accounts are ordinary users.
- **BookStack:** a honeypot. Its form has a second "Name" field
  (`username`) in an `aria-hidden` container, a pixel wide. BookStack
  refuses a sign-up that fills it ("validation.prohibited"). The scan
  skips inputs a person can't see or reach: hidden from assistive tech,
  out of the tab order, a pixel wide, off the page, or transparent.
- **Redmine:** its rules took a 20-character password with two of each
  kind of character. The scan's strongest shape always has that.
- **WordPress:** the sign-up page is `wp-login.php?action=register`, now
  among the paths tried. `/login` isn't a page on a fresh WordPress, and
  its home page has no sign-up link. The site's name, "Register Lab", is
  in the sign-in page's title, which once made the sign-in form look like
  a sign-up form. A form with one password and a "Log In" button is now
  a sign-in form, whatever the title says. The emailed link opens a page
  with a suggested password in a field that can be shown as text. The
  scan replaces it with its own.
- **Joomla:** two symbols, two capitals, and two digits, met by the same
  strongest shape. The email field asked for twice was filled twice.

Rules no app here has, such as a short maximum length, no symbols, or an
alphanumeric pattern, are covered by `TestRegisterOdd` in
`checks/auth/register_odd_test.go`. That test also covers two-step forms,
a terms page, a code instead of a link, and passwordless sign-up.
