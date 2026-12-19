# DVWA, at each security level

[DVWA](https://github.com/digininja/DVWA) at its four security levels, each
with its own database, for checking what a signed-in scan finds against what
DVWA's source says is there. It isn't part of CI: a full scan of the four
takes about 20 minutes.

```sh
docker compose -f test/labs/dvwa/compose.yaml up -d
python3 test/labs/dvwa/setup.py                # creates each database
python3 test/labs/dvwa/probe.py path/to/yawast # scans all four, compares with expected.json
```

| Level      | URL                    |
|------------|------------------------|
| low        | http://127.0.0.1:8671/ |
| medium     | http://127.0.0.1:8672/ |
| high       | http://127.0.0.1:8673/ |
| impossible | http://127.0.0.1:8674/ |

Sign in as `admin` / `password`. The scans exclude `/security.php` (which
changes the level) and `/setup.php` (which resets the database). Recreate the
lab (`down -v`) before a run you compare: scans leave test content in the
guestbook and uploads.

`probe.py` compares, for each finding under `/vulnerabilities/`, the module,
the rule, and the input (`expected.json`). It prints the sign-in notes too:
a scan that lost its session and couldn't sign in again finds less, and that
is a failure to look at, not a result.

## What each level has, and what's found

From DVWA's source (`vulnerabilities/*/source/*.php`). "Found" is the
finding the scan reports; "—" marks a known gap.

| Module | low | medium | high | impossible |
|---|---|---|---|---|
| Brute force (`brute`) | SQL injection in the username (found); the password in the URL (found) | escaped; slow failures; password in the URL (found) | a token; password in the URL (found) | lockout; POST |
| Command injection (`exec`) | found | `&&` and `;` stripped: found (`\|`) | `\| ` stripped: found (`\|sleep`) | allow-list |
| CSRF (`csrf`) | GET password change, no current password (found, and held: never submitted) | Referer check (found: no current password) | token, JSON (found: no current password) | asks for the current password |
| File inclusion (`fi`) | found | `../` and `http://` stripped once: found | `file*` allowed: found (`file:///…`) | allow-list |
| File inclusion's `file3.php` | the User-Agent, Referer, and X-Forwarded-For shown unescaped (reflected XSS: found, every level) |
| File upload (`upload`) | anything (found: runs PHP, serves HTML) | `image/png` or `image/jpeg` declared: found (a `.php` sent as `image/png` runs) | extension and `getimagesize`: needs another flaw to run | — |
| SQL injection (`sqli`) | found | POST, numeric: found | second order (set in `session-input.php`, used on the page): found (`inject.sqli.second-order`, the MySQL error quoting the marker; `session-input.php` also reflects the id: found as XSS) | prepared |
| Blind SQL injection (`sqli_blind`) | found | POST, numeric: found | the `id` cookie, set by `cookie-input.php`: found (time-based) | prepared |
| Weak session IDs (`weak_id`) | a counter (found) | `time()` (found) | md5 of a counter (found) | random |
| DOM XSS (`xss_d`) | found (executes in the browser) | `<script` blocked server-side: found (`</select><img>`) | allow-list server-side: found (after `#`) | not decoded |
| Reflected XSS (`xss_r`) | found | `<script>` stripped: found | `<s.c.r.i.p.t` stripped: found | encoded |
| Stored XSS (`xss_s`) | both fields: found | the name: found | the name: found | encoded |
| CSP bypass (`csp`) | the `include` value is a script URL (found as XSS); CSP allow-list bypass (found) | written raw (found as XSS); nonce reused (found) | written raw, though the form has no `include` field (found: the field is guessed, then XSS); a JSONP callback written back whole, under `script-src 'self'` (found) | `include` still written raw, no field (found as XSS; the CSP stops inline script) |
| Open redirect (`open_redirect`) | found | `http(s)://` refused: found (`//host`) | must contain `info.php`: found | allow-list |
| API (`api`) | | | `health/connectivity` pings its `target` (blind, time-based: found, every level, via the OpenAPI document whose server is a placeholder) | |
| CAPTCHA (`captcha`) | needs reCAPTCHA keys; its password change asks for no current password (found) |
| Authorization bypass (`authbypass`) | the admin-only page served to any user: found with a second account (`--login-user2 gordonb`, `auth.access.idor`) | | the page refuses other users: not reported | |
| Broken access control, JavaScript, cryptography | client-side puzzles, or need more than a second user: out of scope | | | |

Second-order SQL injection (high) was the known gap; `inject.sqli.second-order`
finds it. The authorization bypass needs a second account: add
`--login-user2 gordonb --login-password2 abc123` to the scan.

## What the audit fixed

Running this lab found problems that weren't DVWA's, each fixed with tests (and
xenon scenarios where the behavior is general):

* A signed-in scan changed the account's password: DVWA changes it with a GET
  (two password fields, now held whatever the method), and the password rule
  check let a GET form's submission through in the browser.
* Signing in again failed: the browser checks' page loads, sharing the new
  session, replaced the sign-in form's token; re-sign-in now happens in a
  browser context of its own. A check fetching the site's PHP pages requested
  `logout.php`; sign-out links are never sent with the scan's session now.
* A 401 from the API's `check_token` looked like a lost session, until the
  scan ran out of sign-ins; a page that needs the session now confirms it.
* False positives: request smuggling against Apache alone, a CSRF token
  "accepted" when even the real one was rejected (stale), and command
  injection timed against another check's sleep in the same PHP session.
* The low level's XSS went unfound: `inject.ssrf`'s cloud metadata
  addresses, sent to the file inclusion page's `page`, each held a PHP
  include for a minute, and with it the session's lock, so every request of
  the scan queued behind them and timed out (`xss_r` and `xss_s` among
  them). An input whose fetch times out is now sent no more such addresses.
* The admin's password, `password`, was reported as returned on every page
  that uses the word; a password of letters only now counts only where it
  stands as a value (an input's, a JSON string, a cell).
