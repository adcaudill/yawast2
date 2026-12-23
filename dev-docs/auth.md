# Signing in: design and roadmap

How a signed-in scan is set up and carried out, and where each method still
to come fits. User documentation: `docs/web.md` (Signing in), `docs/ci.md`,
`docs/mcp.md`.

## The pieces

```
 --login-* flags ─┐
 --config  auth:  ├─► auth.Config ─► engine.Settings.Auth ─► auth.login (checks/auth)
 mcp --config     ┘   (accounts)                             │  signInAccount: by method
   + scan{accounts}                                          ▼
                                                httpx.Session{Cookie, Headers,
                                                  Secrets, SendsTo} + SessionGuard
```

- **`internal/auth`** is configuration only: `Config` (an ordered list of
  `Account`s), the methods' settings, `Secret`, and validation. It makes no
  requests and imports nothing of the engine's, so the CLI, the MCP server,
  and checks all share it.
- **Accounts are ordered.** The first is the scan's own: the crawl and every
  check run as it. The second is the one `auth.cross-account` tries the
  first's pages as. Checks call `env.Settings.Auth.Primary()` and
  `Second()`. Both are nil-safe, as are `User()` and `Password()`, which give
  "" for a method without them.
- **An account has at most one sign-in method** (`form`, `basic`), and any
  number of **credentials sent as they are** (`bearer`, `headers`, `cookie`),
  alone or with the method: a form sign-in that also needs an API key.
  `Kind()` names the method (`static` when there's none). `Browser()` says
  whether it signs in through the headless browser, which only browser
  methods can do: checks that need a sign-in to repeat (session fixation,
  sign-out, LDAP wildcards) test only those.
- **`Secret`** never prints: `String`, `%#v`, slog, JSON, and YAML all give
  `[redacted]`. `Value()` is the only way to read one. In a file, a secret is
  a string (with `${NAME}` expanded by the config loader), `{env: NAME}`, or
  `{file: PATH}`. Every account's secrets go into `httpx.Options.Secrets`
  when the scan starts (redacted from evidence even if never sent), and into
  the session's `Secrets` once signed in.
- **`hosts`** bounds where credentials go. The session's `SendsTo` allows
  the target's host, the hosts the account lists, and the hosts the app
  itself sent its `Authorization` header to while signing in. The client
  sends a request to any other host without the session. On the MCP server,
  an account may be used only on a target its hosts list, so an agent can't
  point a form's password at a site of its choosing.
- **`check`** (`url`, `logged-in`, `logged-out`) replaces the global
  `--login-check-url` and match flags, per account.

### 1Password

`internal/auth/onepassword.go`. `OnePassword` (on `Form` and `Basic`, the
latter for Digest and NTLM too) names an item. `Config.Validate` reads it
once with `op item get --format json`, before the account is checked, and
takes the item's fields by purpose (`USERNAME`, `PASSWORD`), the `OTP`
field's `otpauth://` value as the TOTP secret, and the primary URL as
`ItemURL`, used as the sign-in page when on the target's host. Values given
in the configuration win. `Secret` also takes `{op: ref}` (`op read`). `op`
is called through the package variable `runOp`, which tests replace, with a
two-minute timeout for approving it in the app. Its error message is passed
on without the `[ERROR] date time` prefix. It never holds a secret.

Passkeys: 1Password doesn't export a passkey's private key, through `op` or
otherwise, so a 1Password-held passkey can't be loaded into Chrome's virtual
authenticator. The passkey plan below registers a key of yawast's own
instead. An item could store that key (as a document or concealed field) for
`passkey` to read, but not use the site's 1Password passkey itself.

### Sources

| Source | Builds | Notes |
|---|---|---|
| `--login-user`, `--login-user2`, ... | `auth.Legacy` | Form accounts only; passwords also from `YAWAST_LOGIN_PASSWORD{,2}` |
| `--config` file, `auth:` key | `auth.ParseValue` | Strict: unknown keys are errors. Can't be combined with `--login-*` |
| `yawast mcp --config`, `auth:` key | the same | Every account needs `hosts`. Agents pick by name (`accounts`), and `list_accounts` shows summaries |

`scan.Request.Auth` carries file and MCP accounts into `scan.Prepare`, and
`accountsFrom` picks between them and the flags.

### Signing in (checks/auth)

`signInAccount(ctx, env, acct, mode)` dispatches by method:

- **Browser** (`form`): `signIn`, as before. The mode says where:
  `signInFirst` uses the shared browser context; `signInAgain` (the guard
  restoring a lost session) uses a context of its own, then shares the
  cookies; `signInApart` (another account's session) uses a context of its
  own and shares nothing.
- **Direct** (`basic`, and credentials sent as they are): `signInDirect`
  builds the session from `Account.Static()`. A 401 on the target page is a
  failed sign-in.

`sessionGuard` sets up `httpx.SessionGuard`. A browser session is always
watched and restored by signing in again. A direct session can't be renewed,
so it's watched only when its `check` says how to tell, and a confirmed loss
fails the guard, marking the report incomplete.

### The browser

`browser.Pool.UseCredentials` (set by `engine.Env.Browser`) gives the
browser `httpx.Client.BrowserCredentials` for each URL: `--header` and
`--cookie` on the target's site (the scope's domain, or the target page's
host), and the session's headers, cookies, and challenge credentials on the
hosts its `SendsTo` allows. A session the browser signed in itself
(`BrowserHeld`) isn't handed over, and isolated tabs (a session of their own)
get only `--header` and `--cookie`. Each tab sets the cookies in its browser
context for the target, and, when there are headers or a login, owns the
tab's Fetch interception. It adds the headers a request lacks and answers
`authRequired` (Basic, Digest, NTLM, which Chrome negotiates itself). A Tap
shares that interception, adding the same headers to what it continues. The
credentials are read per request, so a renewed token reaches the browser
too.

### The inbox

`auth.Inbox` (the auth section's `inbox`) configures a mailbox:
`imap`/`pop3` (`auth.MailServer`: host, port, user, password as a
`Secret`, tls implicit/starttls/none, mailbox, insecure), or `oob: true`
for addresses on the scan's interactsh session. `internal/inbox` reads it.
`Mark` records where the mailbox is (IMAP: UIDNEXT and UIDVALIDITY; POP3:
the UIDL set; interactsh: the messages so far), and `Wait`/`WaitFor` poll
every two seconds for the first message after it that matches (by the
address it was sent to), so nothing depends on clocks. IMAP (go-imap v2)
selects read-only and fetches with `BODY.PEEK`. POP3 is a small client of
our own, so STLS works, with a session per check and no DELE. Interactsh's
SMTP interactions carry the message in `raw-request`, and an address is
`<tag>@<payload host>`. `Message` (go-message) gives the text and HTML
parts, `Code()` (a run of digits, or a code of capitals and digits, that
the line or subject says is a code; otherwise a lone 6-digit number;
nothing when ambiguous), and `Links(host)` (the target's links,
confirm/verify/sign-in ones first; not unsubscribe or privacy links).
`Address(tag)` gives a plus-address or an interactsh address. In
`signInWith`, the inbox is marked before anything is sent; at a code page
without `totp`, `codeSource` waits for the account's email (`EmailOf`:
`email`, or a user name that is an address).

Magic links (done): `magic-link: {email, url}`, a browser method.
`magicLinkSignIn` submits the address on the sign-in page (`SubmitLogin`
with no password), leaves a code page to the code step, and otherwise waits
for the email and navigates to `Links(target host)[0]`. Following it must
change the target's cookies or bring an `Authorization` header, or the
sign-in fails. The link and its long query values are added to the client's
secrets. Validated on Ghost 6 members (`test/labs/inbox`).

Registration (done): `auth.Register` (`count`, `url`, `fields`), which
needs an inbox (and plus-addressing or `oob` for more than one account).
`auth.login` calls `registerAccounts` before signing in. For each account,
`registerOne` takes `Inbox.Address(tag)`, a random password, and an
isolated tab. `findSignupPage` checks the configured page, the target, the
sign-in page and their sign-up links, then `signupPaths`.
`browser.Tab.SubmitSignup` (`findSignupJS`) finds a form with a password
and an email or username that says it signs up, classifies its inputs
(email, username, password, first, last, name, required text, terms, never
a newsletter box), fills them with real key events, and submits. A CAPTCHA
on the page refuses. The confirmation email is waited for (the inbox's
wait when the page says one was sent, else 20s), and its link is followed,
with `SubmitPassword` if an activation page asks again. A sign-in with
`signInAccount(signInApart)`, by email then by username, decides whether
the account is kept. `Config.Add` appends the kept accounts.

Invitation (done): `register.invite` (`auth.Invite`: `by`, `url`, `role`)
has `registerOne` call `inviteOne` (`checks/auth/invite.go`) instead of
signing up. `Config.Inviter` picks who invites, only among the scan's
chosen accounts, so `--account` and the MCP server's limits hold. One
invitation is sent at a time (`inviting`, kept in the scan's KB with the
form's page once found); each is then taken up in the account's own tab.
`open` looks for the form from the page signing in led to
(`browser.InviteControls`, `UserAdminLinks`), then its menus, then
`invitePaths` and `userListPaths`, at most `maxInvitePages` pages; a page
whose form brought no invitation is set aside (`bad`). `findInviteJS`
classifies the form's fields and reads its roles from selects, radios, and
custom controls. `SignupForm.Admin` is an administrator's role any control
shows as the current choice: while it's set and `role` isn't, nothing is
sent. A form that fails or comes back blank is sent again with the same
address, so no second account is left. `passOn` waits for the email, or
reads a link or password shown to the inviter; `signup.accept` and
`replaceGiven` take it up. The account is kept only if it signs in.
Shared links aren't judged as tokens. Lab: `test/labs/invite`.

`signup.fill` loops over the form and the steps after it (at most
`maxSignupSteps`). When the same form shape comes back after submitting,
the site refused it, and the page's text says why: a password (the next of
`passwordCandidates`, which the browser's validity check has already
filtered), an address taken (a new one), an address refused (stop, with
advice), or a username (letters only). `passwordCandidates` reads
minlength, maxlength, pattern, and hints ("8-12 characters", "at most N",
"letters and numbers only"). The strongest shape is 20 characters with two
of each kind of character. Honeypots (`trap` in `findSignupJS`) are inputs
hidden from assistive tech, out of the tab order, a pixel wide, off the
page, or transparent. A form with one password and a sign-in button is a
sign-in form whatever the page title says. Tested by `TestRegisterOdd`
(app modes) and validated on Gitea, BookStack, Redmine, WordPress, and
Joomla with Mailpit (`test/labs/register`).

Password reset (done): `auth.password-reset` (checks/auth/reset.go), at
intrusive, with an inbox. `resetAccount` picks a registered account (not the
scan's own when there's another), else any with an email. `find` locates
the reset form (`browser.Tab.FindReset`: one address or username input, no
password, reset words, search boxes skipped). `capture` fills it in a fresh
browser context and holds the request with a Tap. `send` replays it
anonymously, with only its own cookies, edited (forged headers) or with a
new body (otherAddressVariants). `request` waits for the email and records
each link and token in `issued`. Throttling is waited out within
`maxThrottleWait`: a stated limit (`throttled`, also reading the page a
redirect leads to), or a silent one (`silentlyThrottled`: the form shown
again, or the same answer as the request that brought an email). Waits
follow `silentWaits`. `testUse` runs only for registered accounts: it signs
in (WordPress revokes reset keys on sign-in), asks for two links, and
resets with `resetWith`. That calls `Tab.SetPassword` with the account's
identity (BookStack asks for the address, Joomla for the username first),
ignoring sign-in forms such as Joomla's module, and signs in with the new
password before keeping it. Tested by `TestPasswordReset` and validated in
`test/labs/register`.

Email header injection (done): `inject.email-header`
(checks/inject/mailheader). `candidates` picks crawled forms with an
address field and a message, name, or subject, and no password, contact
forms first, at most `maxForms`. For each, the address, name, and subject
fields get a marker in the browser (`Tab.FillForm`), the request is held
(`Tab.HoldSubmit`, shared with the reset check), and it's sent again with
the marker replaced (`build`: form, JSON, multipart, or query) by the
field's value, a line break, `Cc:` and an inbox address unique to the
attempt, and an `X-Yawast-Test:` header to take whatever the site appends.
Cc rather than Bcc: the address is in the message's own headers, so a
catch-all mailbox (Mailpit's POP3) proves it too. `collect` waits once for
all of them. An auth section with only an inbox is kept (`accountsFrom`).
Validated in `test/labs/mailheader`.

TOTP enrollment (done): `register.totp` (`Register.TOTP`, `TOTPURL`).
After each account is made, `enrollAndCheck` runs `enrollTOTP` and then
signs in. `enrollTOTP` signs in an isolated tab, then loops up to
`maxEnrollSteps` over pages (configured, the landing page, the target,
`totpPaths`, and links toward two-factor settings) and over the page's
state (`Tab.FindTOTPSetup`): secrets with a code input (enter the code,
then check the input is gone or the page says it's enabled), secrets
without one (go on), a password check (`SubmitTOTP` with the password), a
"Can't scan it?" control (`TOTPReveal`), a set-up control (`TOTPGo`,
including a hidden one a narrow window folded into a menu), or nothing yet
(read again after 2s, for single-page apps). `totpSecrets` takes otpauth
URIs, then keys shown, then QR codes (`Tab.QRImage` screenshots, decoded
with gozxing). The account gets `Form.TOTP`, `Recovery`, and
`TOTPEnrollment` (the settings page setting up started on, other hosts the
page sent the secret to while a Tap watched, and whether that page shows
the secret again).

Second factor, before the code (done): `auth.mfa-bypass`
(checks/auth/mfabypass.go, final, safe) runs on up to two accounts with a
second factor, configured ones included. `halfSignIn` (mfastate.go) signs in
with the password and leaves the tab at the prompt, returning the cookies
and any bearer tokens in the answers so far; `testBypass` compares private
pages and API calls (`privatePages`) signed in, half signed in, and
signed out (`reached`). The other tests are methods of `totpTester`, run by
`auth.totp` and, with emailed codes (`digits` set), by `auth.email-code`:
the code step's request edited (mfastep.go), remembered devices
(mfatrust.go), a second account registered for the purpose (mfasecond.go),
and other ways in (mfaways.go). A sign-in with a TOTP code waits for a fresh
step, so tests share sign-ins, or spend a recovery code, where they can, and
`mfaRun` (totpcheck.go) splits them over three accounts, tested at once;
`totpTester.room` signs in before more than four codes are refused in a
row, since a locked account looks sound to every test after. Not tested:
SMS and push, an emailed code's lifetime, and changing the password or email
address before the code other than as pages reached.

Two-factor checks (done): `auth.totp` (checks/auth/totpcheck.go, final,
intrusive). `totpAccount` picks a registered account with an app, not the
scan's own nor the reset check's when there's a choice. Sign-ins choose
their code through `withCode` (a context value that `signInWith` reads at
the code prompt, and that limits `signIn` to one attempt, since a refusal
is the answer). `halfSignIn` stops at the prompt and keeps the cookies for
the bypass test, judged by `findOracle`. The tests run in order: bypass,
reuse (after `waitFreshStep`, with `markUsed` so ordinary sign-ins skip
the step), window (offsets of 4 and 10 steps), recovery, lockout
(`maxWrongCodes`, then the right code once), and disable
(`Tab.DisableTOTP`, which accepts confirm dialogs and reports whether the
site asked for the password or a code). Disable is skipped when the
lockout test locked the account.

Second pass: the browser window is 1366x900 (`chromedp.WindowSize`).
`about`/`section` in the TOTP scripts attribute a plain control to the
first enclosing part of the page that names a feature. `Tab.SetUpRecovery`
(after enrollment, when no codes were seen) presses a backup-codes control,
answers a code step, reads the codes, and confirms. `recoveryKey` makes
`signInWith` press `Tab.UseRecovery` before the code. `crossSessionOracle`
falls back to `oracle.byStatus` when the page differs in every session.
`waitFreshStep` skips used steps.

The email series is done: inbox and emailed codes, magic links,
registration, password reset, and email header injection.

## Adding a sign-in method

1. A settings type in `internal/auth` with its YAML keys, a field on
   `Account`, and its rules in `validate` (it counts toward "one sign-in
   method"). Extend `Kind`, `Browser`, `User`/`Password` if it has them,
   `Secrets` (everything it holds, and the header values made from them), and
   `Summarize`.
2. A signer in `checks/auth`, from `signInAccount`: either a browser flow or
   a direct one that returns a `*signedIn` with an `httpx.Session`. Set
   `SendsTo: sendsTo(env, acct, extraHosts)`.
3. A `Restore` in `sessionGuard` if the method can get fresh credentials.
4. Tests: parsing and validation in `internal/auth`, an end-to-end scan in
   `checks/auth` against an `httptest` server, and the docs' table in
   `docs/web.md`.

## Roadmap

Each remaining gap from `comparison.md` ("Signing in and staying signed
in"), and passkeys, as it fits the pattern above.

### OAuth2 client credentials (done)

`oauth2: {token-url, client-id, client-secret, scope, audience, params, client-auth}`,
a direct method (`checks/auth/oauth2.go`). The token request goes without
the scan's session or `--header`/`--cookie` (`httpx.Anonymous`). The
client authenticates with Basic, then the form on `invalid_client` (the
method that worked is remembered for renewals). The session's `RenewAt`
(a minute, or a fifth of the token's life, before `expires_in`) has the
guard fetch a new token before the next request (`SessionStats.Renewed`). A
renewal that fails isn't a loss: the token in hand serves until a request's
401 shows it lost, when `recover` fetches one. The token endpoint's host
needn't be in `hosts`, which bound only where the token goes. Validated
against Keycloak in `test/labs/oauth2`.

Next for the same signer: the refresh-token grant, and a `header`/`prefix`
for APIs that want the token elsewhere than `Authorization: Bearer`.

### Token from a command (done)

`command: {run, header, prefix, every, timeout}`, a direct method
(`checks/auth/command.go`). The program runs without a shell, with a
timeout. The trimmed stdout is the token, or a JSON object's
`access_token`, `accessToken`, or `token`, with `expires_in`. Stderr is
discarded and a failure reports only its exit status. `Restore` runs it
again, and `RenewAt` is the sooner of `every` and the expiry. Accounts come
only from the operator, so an MCP agent can pick one but never define one.
Validated with `curl` against Keycloak in `test/labs/oauth2`.

### TOTP second factor (done)

`form: {..., totp: <secret>}`, a base32 secret or an `otpauth://` URI,
generated by `internal/totp` (RFC 6238, tested against the RFC's vectors).
`browser.Tab.SubmitCode` is the step after the password: it finds the
one-time code input (`autocomplete="one-time-code"`, a name or label like
otp, passcode, 2fa, or authenticator, or 4 to 8 one-character boxes, on a
page without a password input), types the code, and records the result in
the `LoginAttempt` (`CodeSent`, and `CodeAsked` if the page still asks).
`SignedIn` is false while a code is asked for. `checks/auth.currentCode`
never enters a step's code twice, and skips one within 3 seconds of
expiring. The same step can serve recorded logins. Validated on Gitea 1.21
(`test/labs/gitea/enroll_totp.py`).

### Recorded or scripted logins (done)

`script: {recording | steps, user, password, totp, 1password}`, a browser
method. `auth.ParseRecording` reads Chrome DevTools Recorder's export (the
`@puppeteer/replay` schema): navigate, click, doubleClick, change, keyDown,
waitForElement, and waitForExpression are replayed. setViewport, scroll,
hover, keyUp, close, and emulateNetworkConditions are skipped. Steps in
another target or a frame, and customStep, are refused. Hand-written steps
(`navigate`, `click`, `fill`, `press`, `wait`, `until`) become the same
`ScriptStep`s. `${user}`, `${password}`, and `${totp}` are checked when the
configuration loads, and expanded per step (`${totp}` through
`currentCode`).

`browser.Tab.RunSteps` resolves a step's selector alternatives in the page
(`findStepJS`). Each is a chain from an ancestor to the element, stepping
into each link's shadow root. A link is CSS, `aria/<name>[role="..."]`,
`xpath/`, `text/` (an exact text match, then a control, first), or
`pierce/`. It marks the element through shadow roots, then clicks with a real
mouse event at its middle (`clickStep`, falling back to the page's own click
when something covers it). It types by focusing the element from script and
sending real key events. A `change` into a password input whose value named
none of the account's is reported (`ScriptResult.Literal`), noted, and
redacted. `scriptSignIn` takes the first page typed into, without its
query, as the sign-in page the guard watches, and the session capture is
shared with form.

### HTTP Digest and NTLM (done)

`digest:` and `ntlm:` accounts (both `{user, password}`). `httpx.Session`
carries a `Challenge`, which `do` puts on the request's context. The client's
transport (`challengeTransport`) answers 401s for such requests, and only on
the hosts the account's `SendsTo` allows, which redirects included. Digest
uses `github.com/icholy/digest`, which remembers the challenge per host.
NTLM uses `github.com/Azure/go-ntlmssp`'s message functions in a loop of
yawast's own (`ntlmRoundTripper`). An account's requests go one at a time,
over a transport limited to one HTTP/1.1 connection per host, and every
response is read before the next request goes out, so a handshake's three
requests share the connection they authenticate. A request is first sent
without credentials; on an authenticated connection that's all it takes.
go-ntlmssp's own Negotiator didn't work here: it keeps the first 401's body
unread while handshaking, which deadlocks with one connection per host. Both
are validated in `test/labs/http-auth`: Apache's `mod_auth_digest`, and
pyspnego as an NTLM acceptor.

### Scan as several users (done, for access control)

`Account.Role` (admin, user, guest; `Rank` 3/2/1) and `Config.Pairs`: with
any role given, every (owner, reader) pair where the reader has no more
access, so peers come both ways, lower roles read higher roles' pages, and
an administrator is never a reader. Without roles, the first account's
pages are paired with each other account, as `--login-user2` always was,
so an administrator given first doesn't produce false findings.
`auth.cross-account` signs in every account apart (`signInApart`). It
crawls each owner other than the first (`crawlAs`: GET, `storing.NewLinks`
so nothing hazardous or signing out, up to 150 pages) and runs `crossCheck`
for each pair (up to 12). Hits are gathered by URL (`crossHits`) into one
finding a page that names every reader, marked `escalation: vertical` when
a lower role reached it. Validated on Kimai (`test/labs/kimai`).

Next: running every check as each account (the scan's checks run as the
first), and a crawl per account through the browser for single-page apps.

### Passkeys (done)

A browser method (`passkey: {credential, user, url}`), and `Form.Passkey`
for a security key as a second factor. The credential is a yawast passkey
file (`auth.PasskeyFile`, version 1: RP ID, credential ID, a PKCS#8 P-256
private key, user handle) held as a `Secret`.

- `browser.Tab.AddAuthenticator` adds Chrome's virtual authenticator (CTAP2,
  internal transport, resident keys, user verification, automatic
  presence), and the passkey, with its signature counter at the current
  Unix time so it rises across scans. The credential goes through a params
  type of our own (`addCredential`), because cdproto's sends the newer CMTG
  fields, which current Chromes refuse.
- `WebAuthn.credentialAsserted` and `credentialAdded` events say what the
  authenticator did (`PasskeyUsed`, `PasskeysCreated`).
- `signInWith` adds the authenticator before the sign-in page loads, so a
  page that asks as it loads is answered. `passkeySignIn` presses the
  passkey control (`ClickPasskey`), or types the username first.
  `WatchWebAuthn` counts each page's non-conditional `credentials.get`, and
  a page that asked and got nothing (`LoginAttempt.KeyAsked`) hasn't signed
  in.
- Registration (`yawast auth passkey register`) runs the sign-in, then
  `RegisterPasskey`, a step not in the registry: the authenticator starts
  empty, the page's "add a passkey" control is pressed, with a name filled
  into the field beside it, and the created credential is saved with mode
  0600.
- Tests use go-webauthn as the relying party (`checks/auth/passkey_test.go`):
  registration, passkey sign-in twice, an unknown passkey, and a second
  factor. Validated on Gitea 1.24 (`test/labs/passkey`).

Still to do: conditional mediation (autofill-only passkey sign-ins, with no
button or username step), and testing sites' passkey handling as findings
(a replayed assertion, a counter that doesn't rise, user verification the
server ignores, an origin or RP ID it accepts wrongly).
