# Registration: accounts the scan makes, confirmed by email

Twelve apps with open sign-up, each its own way, send their mail to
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
| Keycloak 26.4 | 9022 | the `lab` realm's account console (`/realms/lab/account/`): username, email, names, password twice | Keycloak's default | an email verification link |
| Mattermost 10.11 | 9023 | email, username, password (after a "View in Browser" page) | Mattermost's default | an email verification link |
| Wiki.js 2.5 | 9024 | email, password twice, name | Wiki.js's default | an email verification link |
| Nextcloud 30 | 9025 | the Registration app: an address, then a username and password | Nextcloud's default | an emailed code (or link) |
| OpenProject 15 | 9026 | login, password twice, names, email | OpenProject's default | an activation link |
| Paperless-ngx 2.17 | 9027 | django-allauth: username, email, password twice | Django's validators | a verification link (optional: Paperless can't require an address) |
| Flarum 1.8 | 9028 | username, email, password, in a dialog the "Sign Up" button opens | Flarum's default | a confirmation link |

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
is `siteadmin` / `Siteadmin-pass-12345` (Redmine's and OpenProject's is
`admin`; BookStack's and Wiki.js's sign in as `siteadmin@lab.test`). Mattermost's image is built
for amd64 only, and runs emulated on an arm64 Mac (slowly, but it works).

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

## Registration by invitation

With `register: {count: 2, invite: true}` and only the administrator's
account given, the eleven apps with one (all but Keycloak, whose users are
made in another realm's console) each gave two accounts that signed in, by
an emailed link, a typed password, or Mattermost's shared link
(2026-12-23). `../invite/validate.py --register` repeats it; what each app
needed is in [its README](../invite/#things-the-apps-needed).

## Password reset

The same lab tests `auth.password-reset` on the accounts the scan registers:

```sh
yawast scan --config register.yaml --checks 'auth.login,auth.password-reset' --level intrusive
```

| App | Found | Notes |
|---|---|---|
| Joomla 5.3 | `poisoned` (Host), `no-notification` | With no `live_site` in `configuration.php` (the default), Joomla builds the reset link from the Host header. |
| Gitea 1.24 | `token-not-revoked`, `sessions-kept` (the notice not reached: see the note) | Gitea's reset codes are derived from the account, not stored, so an older code works until the password changes. Gitea sends at most one email per account every three minutes, saying nothing when it holds one back. Within the check's ten minutes of waiting, some variants (and, in some runs, the older-link test) go untested, and the report says so. |
| BookStack 24.12 | `sessions-kept`, `no-notification` | Laravel's reset throttle (a minute per address) answers just as a sent email does. The check waits it out. |
| Redmine 6.0 | nothing | Older links are revoked, a used link fails, and other sessions end. It emails a notice of the change. |
| WordPress 6.8 | `no-notification` | WordPress revokes reset keys when the account signs in, so the check signs in before asking for the links it uses. Its notice of a reset goes to the site's administrator, not the user. |
| Keycloak 26.4 | `token-not-revoked`, `sessions-kept`, `no-notification` | Its reset page's address is bound to the session that found it (`tab_id`), so the form is reached again through the sign-in page's link. Other sessions end only when the user ticks "Sign out from other devices". |
| Mattermost 10.11 | nothing | Its reset page is drawn by the app after it loads (slowly, emulated), and is waited for. It emails a notice of the change. |
| Wiki.js 2.5 | `token-not-revoked`, `sessions-kept`, `no-notification`, `weak-token` (126 bits) | "Forgot your password?" is a link to `#forgot` that shows the form on the sign-in page; it's pressed, not followed. |

Things the apps needed:
- BookStack's reset page asks for the address with the new password.
- Joomla asks for the username before showing the password form, and has a sign-in module on every page that mustn't be filled instead.
- Redmine's header has a search box beside its reset form.
- Testing Joomla also turned up a sign-in bug: a wrong password was taken for a sign-in, because the page it ends on has two password inputs (the sign-in form and the module).

## Authenticator apps (TOTP)

With `register: {count: 1, totp: true}`, each account gets an authenticator
app set up, then signs in with its code. `setup.sh` turns on Redmine's
optional two-factor authentication and installs WordPress's Two Factor
plugin (0.14.1, the last for WordPress 6.8). The others offer it as they
come.

| App | How it's set up | Secret read from |
|---|---|---|
| Gitea | security settings, "Enroll into Two-Factor Authentication", a code field | the key shown |
| BookStack | `/mfa/setup`, "Setup" for the mobile app | the `otpauth://` URI in the page |
| Redmine | "Enable two-factor authentication" on My account, then a code | the key shown |
| WordPress (Two Factor) | the profile page's Two-Factor Options: key, QR code, and code field inside the profile form | the key shown |
| Joomla | Edit Profile's Multi-factor Authentication, "Add a new Authenticator App" | the `otpauth://` URI |
| Keycloak | the account console's Signing in page, "Set up Authenticator application" (folded into a menu at the headless browser's width), then a required-action page | the QR code, decoded |

Things the apps needed:
- Gitea's control says only "Enroll". Where it leads (a two-factor URL) says what it sets up.
- WordPress's code field sits inside its profile form. That made the profile page look like a code prompt at sign-in, and its First Name like a name for the app. The plugin's sign-in also submits by itself on the last digit.
- Keycloak draws its account console after its API calls, so the page is read again after a moment. Its sign-up action URL once read as a passwordless sign-up, because of a token in its query.
- Running all six at once against one POP3 mailbox showed that a failed read has to be retried, since POP3 allows one session at a time.

### Two-factor checks

```sh
yawast scan --config register.yaml --checks 'auth.login,auth.mfa-bypass,auth.totp' --level intrusive   # register: {count: 1, totp: true}
```

| App | Found | Notes |
|---|---|---|
| Gitea 1.24 | `no-lockout` | Thirty wrong codes, then the right one signed in. |
| BookStack 24.12 | `code-reuse`, `no-lockout`, `weak-secret` | An 80-bit secret, and no record of codes used. |
| Redmine 6.0 | `no-lockout` | |
| WordPress 6.8, Two Factor 0.14.1 | `window` | Codes two minutes ahead are accepted (the plugin allows four steps either way). Older ones are refused, since it remembers the last code used. It slows down wrong codes, so after thirty the account no longer signs in. |
| Joomla 5.3 | `code-reuse`, `weak-secret` | An 80-bit secret. It limits wrong codes. |
| Keycloak 26.4 | `no-lockout` | Its brute-force detection is off by default. |

No app let the session after the password reach signed-in pages
(`bypass`). WordPress's admin pages differ in each session (nonces), so
there it's judged by status: `wp-admin/` redirects a visitor without a
session and answers a signed-in one 200.

A later pass, with the checks around the code step (other ways in, a code
step without its code, another account's, remembered devices, setting up,
limits on codes got around), found on the same apps:

| App | Also found | Notes |
|---|---|---|
| Gitea 1.24 | `setup-no-reauth`, `sessions-kept` | |
| BookStack 24.12 | `setup-no-reauth`, `sessions-kept`, `recovery-race` | It reads the backup codes, checks the one entered, then writes the list back without it: two of four sign-ins at once got in with one code. |
| Redmine 6.0 | `setup-no-reauth` | It ends the account's other sessions. |
| WordPress 6.8, Two Factor 0.14.1 | `setup-no-reauth` | |
| Joomla 5.3 | `setup-no-reauth`, `session-not-rotated` | The session from the password step is marked as having passed the second factor, and keeps its ID. |
| Keycloak 26.4 | `setup-no-reauth`, `sessions-kept` | |

None let the password alone in by another way, took a code step without
its code, or took another account's. The first run lost WordPress's
`window`: the new tests' wrong codes added up, and its growing delay
refused every code after. The scan now signs in properly before it has had
more than four codes refused in a row, so its own guesses don't lock the
account it's testing.

Turning the app off: Gitea, Redmine, and BookStack asked again or kept a
second factor (BookStack's backup codes). Keycloak removed it from the
account console's plain "Delete", in a session that had just signed in
(`disable-without-reauth`, firm: Keycloak asks again only for older
sessions). On WordPress and Joomla the account was locked out by then.

Recovery codes: Gitea's single scratch code is read from the page after
setup. BookStack's (16, a method of their own) and Redmine's (10, after a
current code) are set up from the security page once the app is on. Each
signed in once and was refused the second time. Gitea and BookStack take
them on a page of their own, reached by the prompt's "use a recovery code"
link.

What the second pass fixed:
- The browser's window is a desktop's (1366x900). At headless Chrome's
  default of 800x600, Keycloak folds "Set up" and "Delete" into a menu.
- A plain "Delete", "Remove", or "Enroll" counts for what the first part
  of the page around it talks about: two-factor, and not a password or
  passkey.
- The reuse test waits for a step no sign-in has used. Gitea and Redmine
  refuse a used step, which looked like the first sign-in failing.

## Account lockout

`auth.lockout` (`--level intrusive`, with `register:`) signs a registered
account in with 11 wrong passwords, then its own:

```sh
yawast scan --config register.yaml --level intrusive --checks 'recon.root,auth.login,auth.lockout'
```

| App | Result |
|---|---|
| Gitea, Redmine, WordPress, Joomla | `auth.lockout.missing`: the right password still signed in |
| Keycloak (the lab realm's default, brute-force detection off) | `auth.lockout.missing` |
| Keycloak with brute-force detection on (failureFactor 10, waitIncrementSeconds 1800) | noted as locking: the right password was refused |
| BookStack | noted as locking: Laravel's sign-in throttling refused the right password too |

## Account activation and deletion

`auth.account-lifecycle` (`--level intrusive`, with `register:`) registers
one more account, for itself. It checks the activation emails, then deletes
that account from its own settings and checks a second session:

```sh
yawast scan --config register.yaml --level intrusive --checks 'recon.root,auth.login,auth.account-lifecycle'   # register: {count: 1}
```

| App | Deletion | Result |
|---|---|---|
| Gitea 1.24 | Settings › Account: the password, "Confirm Deletion", then a Yes/No dialog | deleted; the other session ended |
| BookStack 24.12 | My Account › Delete account, then a confirmation page | deleted; the other session ended |
| Redmine 6.0 | My account › Delete my account, then a confirmation page | deleted; the other session ended |
| Keycloak 26.4 | Account console: the "Delete account" section, its "Delete", then signing in again, then "Confirm" (`setup.sh` turns on the Delete Account required action and its role) | deleted ("User deleted successfully"); the other session ended |
| WordPress 6.8 | none for users | noted; the account remains |
| Joomla 5.3 | none for users (its privacy requests go to an administrator) | noted; the account remains |

No app's activation link was accepted after use, and none emailed a
password. In the databases, only the scan's own registered account remains
on BookStack and Redmine.

Things the apps needed:
- Gitea's control is a page further than its settings page, behind the
  "Account" tab, and says only "Confirm Deletion". The settings page's own
  tabs are followed, and a bare "Delete" or "Confirm" counts for the
  heading it's under ("Delete Your Account") or its form's address.
- Keycloak's "Delete account" is a section that unfolds to show its
  "Delete" button. Pressing the same control again folded it away, so a
  control is never pressed twice. Keycloak then asks for the password again
  ("Please re-authenticate to continue"), and its "Sign In" button is
  pressed only in a step that just gave the password.
- WordPress's reset-style link carries a 20-character random key, about
  119 bits. That is under the 128 that OWASP ASVS asks of session tokens,
  but V6.4.1 asks only that activation codes be securely random. Activation
  tokens are reported for counters, timestamps, and short codes, not for
  that.

## An administrator's actions on a user

`auth.admin-sessions` (`--level intrusive`, with `register:` and an
account with `role: admin`) registers an account, finds it in the
administration, ends its sessions, then disables (or deletes) it:

```sh
cat > admin.yaml <<'YAML'
target: http://127.0.0.1:8998/
auth:
  accounts:
    - {name: siteadmin, role: admin, form: {user: siteadmin, password: Siteadmin-pass-12345, url: /user/login}}
  inbox:
    address: scan@lab.test
    pop3: {host: 127.0.0.1, port: 1110, user: scan, password: Scan-mail-12345, tls: none}
  register: {count: 1}
YAML
yawast scan --config admin.yaml --level intrusive --checks 'recon.root,auth.login,auth.admin-sessions'
```

| App | Found the user | Ending its sessions | Disabling it |
|---|---|---|---|
| Gitea 1.24 | `/-/admin/users`, searched; its page, then "Edit" | none (`no-session-revoke`) | "Disable Sign-In" ticked and saved; the session ended |
| Redmine 6.0 | `/users`, searched | none (`no-session-revoke`) | "Lock"; the session ended |
| BookStack 24.12 | `/settings/users`, searched | none (`no-session-revoke`) | no way to disable: "Delete User", then its confirmation page; the session ended |
| WordPress 6.8 | `wp-admin/users.php`, searched | "Log Out Everywhere" on the user's page: the session ended | no way to disable: the row's "Delete" (shown on hover), then "Confirm Deletion"; the session ended |
| Joomla 5.3 | the administration's user list, searched | none (`no-session-revoke`) | "Block this User: Yes", then "Save" (in the toolbar, outside the form); the session ended |
| Mattermost 10.11 | the System Console's users, searched | "Revoke All Sessions" on the list: noted, not pressed | "Deactivate", then its dialog; the session ended |
| Wiki.js 2.5 | `/a/users`, searched; its rows open the page (not links) | none (`no-session-revoke`) | "Deactivate"; the session ended |

Keycloak isn't in this table: its administrator belongs to another realm
(`master`, at `/admin/master/console/`), and its user list's address names
the realm (`#/lab/users`).

Things the apps needed:
- Gitea's user page shows the user; its controls are on the edit page it
  links to. A box is matched by its own label: the container around
  "Disable Sign-In" names "Is Administrator" too. Gitea answers a
  prohibited user's sign-in with a page that has no password field, so a
  sign-in after disabling is judged by the oracle page, not by the form
  being gone.
- WordPress has no disable, and its "Delete" link is in the user's row,
  shown on hover.
- Joomla's welcome tour sent the browser back to the dashboard from any
  page. `setup.sh` turns it off.
- Mattermost shows "View in Browser" before its sign-in form. Its
  per-user actions are in each row's menu.
- Wiki.js redirects a second after a successful sign-in, which was taken
  for a refusal. Its pages are the same to a visitor, but its profile page
  (`/p`) isn't, so the account pages are now among those that tell signed
  in from not.

No app kept a session after ending it or disabling the account.
`TestAdminSessions` (in `checks/auth/adminsessions_test.go`) covers the
findings on a site that does.

## Account security features, and more of the administrator's page

`auth.account-security` reads the signed-in crawl (plus the usual account
pages, fetched signed in, and the usual session-list APIs) for a session
list, a second factor, and, on an OAuth authorization server, a page of
authorized applications:

```sh
yawast scan --config register.yaml --checks 'recon.root,auth.login,discovery.crawl,discovery.render,auth.account-security'
```

| App | Session list | Second factor | Authorized applications |
|---|---|---|---|
| Gitea 1.24 | none (`no-session-list`) | seen | seen (it's an authorization server) |
| BookStack 24.12 | none (`no-session-list`) | seen | not an authorization server |
| Redmine 6.0 | none (`no-session-list`) | seen | not an authorization server |
| WordPress 6.8 | seen ("Log Out Everywhere Else") | seen (Two Factor) | not an authorization server |
| Joomla 5.3 | none (`no-session-list`) | seen, on the profile editor no link leads to (fetched at its usual address) | not an authorization server |
| Keycloak 26.4 | seen (Device activity) | seen | seen (the account console's Applications) |
| Mattermost 10.11 | seen: its sessions API answers (the list is drawn from a menu) | none: off by default (`mfa.not-offered`) | not an authorization server |
| Wiki.js 2.5 | none (`no-session-list`) | none (`mfa.not-offered`) | not an authorization server |

With `auth.admin-sessions`, the administrator's page for a user had a field
to choose the user's password (`auth.admin.sets-user-password`) on Gitea,
Redmine, BookStack, WordPress, Joomla, and Mattermost (behind its "Reset
password" dialog); not on Wiki.js. Gitea's edit page also has a hidden
decoy password input for the browser's password manager, which isn't
taken for the field.

The lifecycle check's address change (`auth.email-change.no-notification`):
Redmine and WordPress tell the old address (WordPress once the link it
emails the new address is followed, which the check does). Joomla (on its
profile editor, which the check now tries) and Keycloak (its account
console) don't. Keycloak changes the address at once and asks for it to be
verified at the next sign-in, emailing a link whose page has only "Click
here to proceed": the check follows it, and the account goes on to be
deleted. Gitea, BookStack, Mattermost, and Wiki.js offered no field
holding the address that the check could change (Gitea lists addresses to
add).

Testing the address change on Joomla turned up a false deletion: its
profile editor's "Cancel" button sends `task=profile.cancel`, and that
value was read as the button's text ("Cancel ... profile"). A button's
value is no longer read as its label, a bare "Cancel" or "Close" is no
longer a deletion control, and the account must sign in just before the
deletion for its not signing in afterwards to count.

## Nextcloud, OpenProject, Paperless-ngx, Flarum

Four more apps, on stacks the others don't cover: Nextcloud (PHP, its
pages drawn largely by Vue), OpenProject (Rails), Paperless-ngx (Django
and django-allauth, with Django's admin), and Flarum (a single-page
forum, its sign-up and sign-in in dialogs).

Things they needed:
- **Nextcloud** emails a code of mixed-case letters, sometimes with no
  digit (`pCgypdPWxk`): a value labelled "code:" is now read in either
  case. Its sign-up then asks for a username and password on a second
  form, now filled after the code. Its user list is drawn by its script,
  only the rows in view, and searched from the header's "Unified search"
  (which opens "Search in current app"; the page's own box searches
  groups): the search opens through that button, a box meant for
  something else is passed over, the list is searched again whenever the
  row isn't shown, and the row is scrolled into view before its menu is
  opened. Each of the menu's items is a button inside an
  `<li role="presentation">` a click doesn't reach: the button is
  pressed. Its "Disconnect all devices and delete local data" (a remote
  wipe) is never pressed. Its public profile (`/u/<name>`) isn't taken for
  the user's administration page, since it offers no control. Its
  brute-force protection slows every request after the scans' wrong
  passwords, so `setup.sh` turns it off. It sends at most five reset
  emails per user every 30 minutes, then answers as if it sent one, so
  the reset check's later tests go without email there.
- **OpenProject** registered and signed in as it came. Its sessions page
  is `/my/sessions`.
- **Paperless-ngx** has django-allauth's pages for a second factor and
  sessions (`/accounts/2fa/`, `/accounts/sessions/`), now among the account
  pages fetched. Its Django admin sets a user's password in a text input
  labelled "Password", now taken for the field.
- **Flarum**'s home page links its title, "Register Lab", which read as a
  sign-up link and sent the search for the form back to the same page: a
  link to the page itself no longer counts. Its "Sign Up" and "Log In"
  buttons open dialogs, now pressed, and its "Forgot password?" is in the
  sign-in dialog, opened first. An administrator's controls for a user are
  on the user's forum profile, behind a "Controls" menu whose label is its
  aria-label ("Toggle user controls dropdown menu"), in the profile's
  banner (a `<header>`, which isn't the site's header).

| App | Session list | Second factor | Reset | Administrator's actions |
|---|---|---|---|---|
| Nextcloud 30 | seen ("Devices & sessions", by its container's name) | none without the TOTP app (`mfa.not-offered`) | its limit of five emails reached (see above) | no way to end a user's sessions; "Disable account" from the row's menu ended its session |
| OpenProject 15 | seen (`/my/sessions`) | seen | `no-notification` | `sets-user-password`, no way to end sessions; "Lock" ended the session |
| Paperless-ngx 2.17 | seen (allauth's sessions) | seen (allauth's) | `no-notification`, `token-not-revoked` | `sets-user-password`, no way to end sessions; unticking "Active" ended the session |
| Flarum 1.8 | seen (its access tokens) | none (`mfa.not-offered`) | `no-notification`, `sessions-kept`, `token-not-revoked` | no way to end sessions or to disable a user: "Delete" from the profile's "Controls" ended the session |

OpenProject didn't tell the old address of an email change
(`email-change.no-notification`). Self-service deletion: OpenProject has
it off by default; the others offer none.


## Full authenticated scans

Each app scanned at `--level intrusive` with `inject.dom.browser`, as its
site administrator (`role: admin`), registering two accounts of its own
(`register: {count: 2}`) through Mailpit's POP3. The scripts in `scans/`
seed content (`seed`) and print the app's state (`snapshot`) to compare
before and after a scan.

### The regression harness

`harness.py` runs these scans again and compares them with what was
verified: `./harness.py run APP` (or `all`) starts the app, snapshots its
data, scans it with `configs/APP.yaml`, snapshots again, and compares the
report with `expected/APP.json`. It prints the expected findings that are
missing (a regression), the findings not expected (to verify; a new high
or critical fails the run), what the scan changed in the app's data, the
requests and time, and the routes that refused requests. Findings are
matched by rule and path, with IDs and the scan's own names generalized;
those that come and go between runs (races, email limits) are marked
optional. `./harness.py accept APP REPORT` records a verified report as the
app's expected findings. Run `setup.sh` once first, and build yawast
(`go build -o yawast ./cmd/yawast`, or `--yawast PATH`).

```yaml
target: http://127.0.0.1:9028/
auth:
  accounts:
    - {name: admin, role: admin, form: {user: siteadmin, password: Siteadmin-pass-12345}}
  inbox:
    address: scan@lab.test
    pop3: {host: 127.0.0.1, port: 1110, user: scan, password: Scan-mail-12345, tls: none}
  register: {count: 2}
```

### Flarum 1.8

About 6,100 requests in under 5 minutes. The scan crawled the
discussions, user pages, settings and notifications, and exercised the
forum's JSON:API (`/api/discussions`, `/api/posts`, `/api/notifications`,
`/api/access-tokens`). The admin panel takes its data inline and calls
the API only to save settings, which the scan holds back. It created no
discussions or posts. Registration worked: two accounts plus the
lifecycle check's own, each confirmed by its email link. The admin-session
check's account was deleted by the administrator.

Fixed:
- **`http.alias-traversal` false positives on `/d/<id>-<slug>../`.**
  Flarum's discussion route ignores the slug, so `/d/2-release-notes./2`
  is the same discussion, not an alias's parent. The check now also
  requests the prefix with random letters after it. An alias maps that
  to a missing file; a route like Flarum's serves the page, and is
  skipped.
- **`auth.session.kept-after-disable`, wrongly reported** after the
  administrator deleted the account. Flarum's page for the deleted
  account's session is a visitor's page (`"userId":0`).
  - The sessions oracle had learned the differences between two
    sessions' pages as noise. On Flarum, those differences are the
    session data that also separates a visitor from a signed-in user.
  - So afterwards the oracle took the visitor's page for signed in.
  - Learning now happens on a copy (`Comparer.Clone`), kept only if a
    visitor's page still doesn't match.
- **Email-change notification never tested.** Flarum's address is in a
  dialog that its "Change Email" button opens. The settings search now
  presses a "Change email" control (`Tab.OpenEmailChange`) when no field
  holds the address. Flarum emails only the new address, so
  `auth.email-change.no-notification` is reported, correctly.

Real, as checked by hand:
- Flarum keeps a session signed in after the account's password reset.
- An older reset link still works after a newer one was sent, and a
  link's submission races (3 of 5 accepted).
- No lockout after 11 wrong passwords, and 10 reset emails in 26 seconds.
- Unconfirmed accounts can sign in, and sign-up says when an address is
  taken.
- `.htaccess` and `web.config` are served as files (rewrite rules, no
  secrets).
- `/assets` redirects with the container's address (`172.23.0.4`).
- A source map is served, and the usual missing headers.

Not tested, and correctly reported as such: password change (Flarum's
"Change Password" emails a reset link; there's no form) and account
deletion (Flarum offers none).

### Wiki.js 2.5

About 5,200 requests in 11 minutes, after the fixes below. Before them, it
was 1,800 requests, one page of three, no administration pages, and 27
GraphQL requests. Now the render step draws 49 pages, including the
administration (`/a/general`, `/a/security`, `/a/mail` and others), and the
checks send about 1,000 GraphQL requests. Settings, authentication
configuration and pages were unchanged after the scan. Registration
worked. New accounts join the lab's Guests group, which has no profile
page, so a registered account has no password or email form; the notes
say so, correctly.

Fixed:
- **Wiki.js wasn't rendered.** Its pages are in-page Vue templates: the
  content sits in `<template>` slots of `<page :tags="...">`, with no
  empty mount element. The navigation, the administration links and the
  GraphQL requests exist only once the script runs.
  `htmlx.ClientRendered` now takes `:prop` and `v-` directive attributes
  as a sign that the page's script draws it.
- **A reset token reported as guessable (high) at 126 bits.** Wiki.js's
  reset tokens are 21 random characters. The reset check now holds tokens
  to the activation check's bar (`guessable`): random tokens under 128
  bits, and short random codes of 32 bits or more, aren't reported.
- **A throttled sign-in taken for a wrong password.** Wiki.js asks to
  "wait 21s" after a few sign-ins. While looking for the password a
  reset had set, the reset check's attempts were refused for that. The
  account's password was lost, so the lockout check couldn't sign in.
  `findPassword` and the session check now wait out a stated limit once
  (`signInAccountWaiting`, `signInTabWaiting`).
- `/p` and `/p/profile` (Wiki.js's profile) added to the settings pages
  tried: its account menu's links render only when the menu opens.

Real, as checked by hand:
- A session's token (a JWT) still works after signing out: `/logout` only
  clears the cookie.
- Sessions are kept after a password reset; an older reset link works
  after a newer one, and a link's submission races (3 of 5); no lockout
  after 11 wrong passwords.
- GraphQL introspection, batching, no depth limit, and the Playground,
  which loads its scripts from jsDelivr without integrity hashes.
- Vue 2.6.14's ReDoS (CVE-2024-9506).

### Paperless-ngx 2.17

The first run sent 1,850 requests in under 7 minutes. It reached the
sign-in page and the Django admin, and nothing of the app: the Angular app
wasn't rendered, and its API's OpenAPI document wasn't found. After the
fixes, it takes 180,000 requests in 24.5 minutes. The render step draws 97
pages, and the injection checks test the API's 126 operations (759 points;
161 more are held back by the safety filter, such as deletes and bulk
edits). Documents, tags and settings were unchanged after the scan.
Registration worked.

Fixed:
- **The app wasn't rendered.** Paperless serves a loading screen inside
  `<pngx-root>`: a logo, "Paperless-ngx is loading...", and a link to the
  docs. That's too much for the empty-mount test. A mount element holding
  little but a loading message now counts as a shell.
- **The API's description wasn't found.** drf-spectacular serves it at
  `/api/schema/`, now among the files probed.
- **A CSRF cookie taken for a session.** Django's `csrftoken` isn't
  HttpOnly, and lives a year, by design: the page's script reads it to send
  back. CSRF cookies are no longer reported as missing HttpOnly or as a
  long-lived session.
- **The admin's add-user form taken for a password change without the
  current password.** A path that adds to a collection of accounts
  (`/admin/auth/user/add/`) is account creation.
- When the second reset email doesn't come (Paperless sent 3 of 10 asked
  for in a row), the scan notes that link revocation wasn't tested, where
  before it said nothing.

Real, as checked by hand:
- Angular 19.2.14 (fixed in 19.2.26).
- Unverified sign-in: the lab's verification is `optional`.
- Old reset links keep working after a newer one (Django's tokens are
  stateless); a link's submission races (5 of 5); no email after a reset.
- The lockout races: in one run, 13 of 20 wrong passwords sent at once
  were checked before the lock (allauth's counter isn't atomic). In the
  next run, the lock held.
- The Django admin sets users' passwords and can't end their sessions.

### OpenProject 15

About 106,000 requests in an hour, most of it the injection checks on
OpenProject's many signed-in forms. The first run took 28 minutes, but only
because the scan lost its session in the injection phase and went on
signed out. The admin account's language and preferences, projects, work
packages and settings were unchanged after the final run; only the scan's
own accounts were added. Registration and activation worked.

Fixed:
- **Signing in again didn't keep the session.** OpenProject, like Redmine,
  signs a session out when a form arrives with a wrong `authenticity_token`.
  Forms collected earlier carried the old session's token, so after the
  scan signed in again, the next form signed it out, and so did the retry.
  The scan gave up after 10 sign-ins in a minute and tested the rest of the
  site signed out. The session guard now remembers which session served
  each anti-forgery token, and sends the current session's in place of an
  earlier one's, retries included (`internal/httpx/formtokens.go`).
- **A payload broke the admin account.** Once signed in throughout, the
  injection checks posted to `/my/settings`, and OpenProject stored
  `user[language] = en')`. OpenProject builds a regex from the language on
  every request, so every page then failed with a 500 for the admin. That
  includes the sign-in step `/two_factor_authentication/request`, which
  produced a false session fixation and "no sign-out" in the same run. Two
  changes:
  - Choice fields (select, radio, checkbox) in edit forms aren't injected
    into.
  - An edit form (PUT/PATCH, or a pre-filled form on a settings, profile
    or edit path) is sent again with its own values after each payload
    the site accepts (`Point.Restore`, `httpx.WithRestore`).
- **Seven IDOR highs, all false.** Both scan accounts can read both demo
  projects. One account's links carried its remembered paging and sorting
  (`/boards?page=1&per_page=20`), and the other's didn't. Links that differ
  only in view parameters are now the same page.
- **A pass-through page as the signed-in page.** A candidate page that
  redirects a signed-in visitor is followed to where it leads, and a server
  error isn't taken as signed in.
- **False content findings:**
  - Password policy settings (`settings[password_days_valid]`) taken for
    passwords shown in a text box.
  - `192.168.0.1` in a JSON-schema sample generator taken for an internal
    address; it sits next to `www.example.com`.
  - The LDAP form's "Example: uid=openproject,...,dc=example" taken for a
    detailed error.
  - Hashed script bundles reported as personal pages cached publicly,
    because they contain the word "admin". Scripts and stylesheets are no
    longer searched for the account's name.

Real, as checked by hand:
- No email to the old address when an account's email changes (Mailpit
  has only the activation mail).
- A common password (`Password1234567!`) is accepted: the lab's rules
  require none of the four character classes.
- Registration says "Email has already been taken"; another session can be
  ended from `/my/sessions` without the password.
- The administration sets users' passwords and has no control to end a
  user's sessions.
- Chargebee's script on `/admin/enterprise` has no integrity hash; source
  maps for the frontend are served.
- The reset email limit held: the reset links weren't tested (noted).

### Mattermost 10

About 16,400 requests in 8 minutes. The render step draws 18 pages and
captures 66 API requests, and the admin console's user pages are reached.
Users, teams, channels, posts and configuration were unchanged; only the
scan's accounts were added, and the one the administrator test disabled
shows as deleted. Registration with email verification worked.

Not reached: the account's own settings. Mattermost's profile, email and
password forms are in a dialog opened from the avatar menu, with no URL, so
the email-change, password-change, session-list and deletion tests say
they found no form. A known gap: the settings search follows links and
paths, not menus into dialogs.

Real, as checked by hand:
- The `X-CSRF-Token` header's value isn't checked: with the default
  `ExperimentalStrictCSRFEnforcement` off, Mattermost only logs a
  mismatch, so `X-Requested-With` alone protects cookie-authenticated
  calls (low).
- Reset emails aren't limited (10 in 77 seconds), and one reset link's
  submission races (5 of 5).
- Sign-up says "email already exists".
- Source maps with the web app's sources are served.
- The lockout held: after 11 wrong passwords the account couldn't sign in.

### Nextcloud 30

About 38,600 requests in 28 minutes. The render step draws 150 pages, its
limit; 526 more client-side pages were found. Users and the admin's
settings were unchanged. One file was added, `yawast.txt` holding
"yawast", in the admin's files: the render step submits the forms it
draws at the intrusive level, and the Files app's "New file" dialog is
one. Registration (the Registration app) worked, though on a day of many
scans Nextcloud's sign-up email limit made one registration fail.

Fixed:
- **The reset links weren't tested.** Nextcloud sent five reset emails and
  then stopped. The poisoning and other-address tests asked first, so the
  tests that use the links got none. The links are now used first, and
  the tests that only send requests go after them.
- **The password form wasn't reached.** Three causes:
  - **Queue order:** Security was among the usual paths queued late,
    past the 24-page bound. A settings tab a page shows now moves up to
    be tried next, and the account's own tabs (security, password,
    sessions) go before the others. The old code also reversed the
    tabs' order.
  - **Scope:** the section (inputs in no `<form>` or `<section>`) was
    judged by the whole page's text, and the devices list's "remove"
    made it look like a deletion form. The scope is now the inputs'
    nearest common ancestor.
  - **Focus:** on a new account's first pages, the first-run wizard holds
    the focus, so the keys typed went to it, and the save button stays
    disabled until the page has checked the new password. Modals that
    don't hold the form are closed first, and a disabled save button is
    waited for.
- Nextcloud's `nc_sameSiteCookielax=true` markers, set at sign-in, were
  reported as long-lived sessions. A value under 8 characters isn't
  taken for one.

Not reached: the device list's "Revoke" control is in a "…" menu, so
ending a session from the list isn't tested (as with Mattermost's
settings, the search follows links, not menus).

Real, as checked by hand:
- Sessions are kept after a password reset, a reset link's submission
  races, and no email follows a reset.
- Bootstrap 3.3.5 (the Recommendations app) and moment.js 2.30.1 (Photos).
- PHP 8.3.28 is behind 8.3.37.
- The shipped `security.txt` expired in April 2026.
- The session cookie is set three times in one response.
- Registration says "maybe you already have an account".
- The admin's user list has no control to end a user's sessions.
- No lockout: the lab turns Nextcloud's brute-force protection off, so the
  scans' wrong passwords don't slow every later request.

### Gitea 1.24

About 119,600 requests in 31 minutes. The API's description is read: 452
operations, 200 tested (the rest over the operations limit, or held back
as destructive). Repositories, issues, labels, wikis and `app.ini` were
unchanged; only the scan's accounts were added. The deletion test deleted
the account it registered for it. Registration with email confirmation
worked, with Gitea's rules of 14 characters of all four kinds.

Fixed:
- **An LDAP injection high on a user's repository search, false.** The
  page echoes the query in its sign-in link's `redirect_to`, encoded twice
  with lower-case hex (`%26q%3de%252A`). The comparer stripped only the
  once-encoded forms, so `e*` and `e*)(objectClass=*` left text a random
  value didn't, and the pages looked different. Twice-encoded and
  lower-case-hex echoes are stripped now.
- `10.2.2.5` read from an icon's SVG path data (`d="m10.2.2.5-.3..."`) as
  an internal address: SVG elements and drawing attributes are skipped.
- The LDAP source form's `placeholder="cn=Search,dc=mydomain,dc=com"` taken
  for a detailed error: placeholders are skipped.

Real, as checked by hand:
- No lockout.
- A common password that meets the complexity rules is accepted on
  change.
- Sessions are kept after a password change and a reset; an older reset
  link works after a newer one; a link's submission races.
- No email after a reset; sign-up says the address is taken.
- `security.txt` lacks `Expires`.
- The README view's CSP is only `frame-src 'self'`.
- Three API operations the description marks as needing credentials
  (gitignore and label templates, licenses) answer without any.
- The OpenID configuration: no `iss` in responses, no PAR, no
  sender-constrained tokens.
- The admin sets users' passwords and can't end their sessions.

### BookStack 24.12

On the clean lab, about 30,700 requests in 27 minutes; the first clean run
took 55 minutes. Users, roles and settings were unchanged. The scan
creates records through the create forms it tests at the intrusive level:
48 books, 16 chapters, 39 drafts and 29 shelves, named with its markers.
Registration with email confirmation worked, new accounts as Viewers.

Fixed:
- **The scan slowed to 20 requests a minute.** BookStack limits exports
  to a few a minute and answers the rest with `Retry-After: 60`. Every
  book has its own export URLs, so the refusals came from many paths, and
  the throttle took them for the site's limit, pausing every request. The
  crawl, meeting exports one after another, also waited out a minute on
  each. Now:
  - Refusals from paths that share a segment (`export`), while other
    pages answer, pause only that route.
  - A request whose own route or path is paused for long answers at once.
  - A refusal right after other pages answered is taken as its path's
    own.
- **Injection tested every record's copy of the same forms and links.**
  After the first run, 50 books meant 50 sets of every form: 277,000
  requests in an hour. Points on records' paths (a position where five
  or more siblings differ) are now three a route. Pages with different
  inputs stay apart, so the `/settings` pages all keep theirs.
- **False positives, each checked by hand:**
  - Four IDOR highs, from each account's "recently viewed" list of books
    both may read. A link the reader's own pages show anywhere isn't kept
    from it.
  - Two more on members' profiles (`/user/<name>`), which every member
    may see. A profile counts only when it shows the owner's email.
  - An SSRF high on the dark-mode toggle, which redirects to the page its
    form names: following that redirect was taken for a fetch.
  - Four second-order SQL injection highs on a book's tags: a sidebar
    listing the scan's own books reshuffled with each save. Differences
    made only of the scan's records don't count.
  - Laravel's "Redirecting to …" body, with a long search URL, taken for a
    page sent with a redirect.
  - On a lab full of the earlier runs' records, two code injection
    criticals and an LDAP high came from pages changing under concurrent
    checks; they don't come back on a clean lab.
- **The default account went untested.** The signed-in crawl never saw
  the sign-in form (`/login` sends a signed-in visitor home), and
  BookStack wasn't among the products. Its `admin@admin.com` / `password`
  is now tried on the page the scan signed in on, and found. The check
  now also signs out with BookStack's form (its token and a button) after
  the sign-in it proves.

Real, as checked by hand:
- The default administrator, `admin@admin.com` / `password`, signs in.
- TinyMCE 6.8.4 (fixed in 7.9.3).
- `web.config` is served.
- The password change asks for no current password and takes a common
  one; the email change asks for no password.
- No lockout; a reset link's submission races; no email after a reset;
  registration says the address is taken.
- The dark-mode and sort toggles redirect to any URL their form names
  (low: the form's token guards it).
- The audit log's IP is the scan's own, as the container sees it.

### Redmine 6.0

About 80,000 requests in 20 minutes. The admin account, projects, issues
and settings were unchanged, apart from the admin's usage state (recent
projects, Gantt zoom). The deletion test deleted only the account it
registered for that. Registration, activated by email, worked, with the
lab's rules of 16 characters of all four kinds.

Fixed:
- **853 news items and 255 issue categories.** The creation budget (25
  records an endpoint) never counted them. Redmine's news form leads back
  to the list it was posted to, which read as "the form again"; its
  category form leads to the project's settings, a page with no ID,
  counted once. Each payload a create form sends to a page with no ID
  now counts. The exceptions are an edit form (its requests carry their
  restore), a sign-in or password form sent back to itself, and a search
  sent on to its results (`?q=`). The final run made 49 news items and 36
  categories.
- **Second-order SQL injection highs on a news item.** Rails escapes `'`
  as `&#39;` and `"` as `&quot;`, a pair the comparer's list of escapings
  didn't have. So a stored value with both quotes stayed in the page, and
  the quoted and doubled versions differed. The pair is stripped now (a
  fix for every Rails app). The check also counts relative times ("30
  minutes") and lone counts as noise, and confirms a difference without a
  database error a third time.
- An XPath injection high on the category form came from answers that
  changed as the payloads made categories; it went once they were
  capped.

Real, as checked by hand:
- A signed-in visit to `/login` redirects to the `Referer`, any host
  (`back_url` itself is checked).
- Links are built from the `Host` and `X-Forwarded-Host` headers.
- No lockout; common passwords are accepted on registration and change,
  where the composition rules allow them; sign-up says the address is
  taken.
- Reset emails aren't limited, and a reset link's submission races.
- An uploaded JPEG keeps its EXIF metadata.
- A source map is served.
- The admin sets users' passwords and has no control to end their
  sessions.

### WordPress 6.8

About 56,000 requests in 25 minutes. Posts, pages, plugins and options
were unchanged. The scan added 120 comments; with the budget fix below, a
scan stops at 25 per form. Registration (WordPress emails a link to set
the password) worked.

Fixed:
- **120 comments, uncounted.** WordPress's comment form redirects to
  `/?p=4#comment-123`, the new comment's ID in the fragment, so the
  creation budget never counted one. A number at the end of the fragment
  is now the record's ID.
- WordPress's bulk-action form (GET, "Delete permanently", with a
  `_wpnonce`) was reported as a state change any site could trigger: a
  GET form with an anti-forgery token isn't.
- A post's password (`post_password`, which editors are shown to share)
  was reported as a password shown in a text box.
- The admin's form for another user, `user-edit.php?user_id=2` with its
  role, was reported as a password change without the current password:
  an account named in the query, on a form with management fields, is
  another account's.

Not reached: the profile's own password change. Its field shows only
after "Set New Password" is pressed, and then only one, where the finder
looks for two or three password inputs.

Real, as checked by hand:
- `/server-status` answers a forged `X-Forwarded-For: 127.0.0.1` (the
  image trusts private-range proxies, the scan's address among them).
- The container's address (`172.23.0.8`) in a redirect when the request
  has no `Host`; `Host` reflected in redirects.
- An uploaded HTML file is served as `text/html` (the admin's upload); an
  uploaded JPEG keeps its EXIF metadata.
- Users are listed at `/?author=1` and the REST API's `/wp/v2/users`;
  registration says the address is taken; no lockout.
- The profile's password change asks for no current password; the admin
  sets users' passwords.
- Reset emails aren't limited, a reset link's submission races, and no
  email follows a reset.
- TinyMCE 4.9.11 and moment.js 2.30.1 are bundled; WordPress 6.8.3,
  PHP 8.3.28 and Apache 2.4.65 are behind.
- An invented HTTP method is answered (PHP takes any).
- Weak, as the rules define them: the `wp-settings-time-1` UI cookie isn't
  HttpOnly, and oEmbed answers naming the post's author (public) are
  cacheable.

### Joomla 5.3

About 8,300 requests in 9.5 minutes: a fresh site, with no articles and
few pages. Users, groups, extensions and settings were unchanged; only the
scan's accounts were added. Registration with self-activation by email
worked, with the lab's rules (12 characters, two each of symbols,
capitals, and digits).

Fixed:
- **The profile wasn't reached.** A fresh Joomla links no profile
  editor, and `index.php?option=com_users&view=profile&layout=edit` is
  none of the usual settings paths. Pages whose generator names Joomla now
  try it first. The email change was then tested, and found real.
- **Its password form wasn't recognized.** The form's multi-factor
  section offers to "Remove" a method, and the finder skips any form that
  speaks of deleting or removing. A form that marks an input as a new
  password (`autocomplete="new-password"`) isn't a delete form.

Not reached: the administration (`/administrator`), which has its own
sign-in, so the administrator's checks didn't find the scan's accounts.

Real, as checked by hand:
- The reset email's link uses the request's `Host` (high): the lab's
  `$live_site` is empty, as a default install's is.
- No email to the old address when the account's address changes.
- A link copies the base64 `return` parameter without encoding, so an
  injected `&` adds a parameter.
- `type[]=` raises PHP's "must be of type string, array given" on the
  feed.
- Sign-up says the address is taken; no lockout; no email after a reset.
- The container's address in a redirect when the request has no `Host`;
  `Host` reflected; an invented HTTP method answered; a source map
  served; Joomla and PHP versions behind.

### Keycloak 26.4

About 5,800 requests in 9 minutes, against the lab realm's account console
(`/realms/lab/account/`), signed in as `labuser` (`setup.sh` makes it; the
administrator is the master realm's). The render step draws the console
(14 pages, 11 of its API's requests). The realm's settings and clients
were unchanged; only the scan's accounts were added. The deletion test
deleted the account it registered for that, from the console. Registration
with email verification worked.

No fixes were needed here: nothing false came up.

Not reached: the password change, which the console's "Update" starts as
a separate sign-in step (`kc_action=UPDATE_PASSWORD`), not a form on its
page; and ending a session from "Device activity", whose control is in a
menu.

Real, as checked by hand:
- No lockout: the lab realm leaves brute-force detection off, as a new
  realm does.
- Sessions are kept after a password reset, an older reset link works
  after a newer one, reset emails aren't limited, and none follows a
  reset.
- No email to the old address when the account's address changes.
- Registration says the address is taken.
- `KEYCLOAK_SESSION` isn't HttpOnly (Keycloak's session iframe reads it;
  the sign-in cookie, `KEYCLOAK_IDENTITY`, is); the console's CSP has no
  `script-src`.
