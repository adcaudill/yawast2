# OWASP WebGoat

[OWASP WebGoat](https://github.com/WebGoat/WebGoat) v2026.5 (and WebWolf,
its attacker's server), for checking what a signed-in scan finds against
the lessons. It isn't part of CI: a scan takes about 25 minutes (about
50,000 requests).

```sh
docker compose -f test/labs/webgoat/compose.yaml up -d
python3 test/labs/webgoat/setup.py                # registers yawastscan
python3 test/labs/webgoat/probe.py path/to/yawast # scans /WebGoat/, compares with expected.json
```

WebGoat is at http://127.0.0.1:8691/WebGoat/ (WebWolf at :9691). Its data is
in memory: recreate the container before a run you compare.

WebGoat is a lesson menu drawn by script (`start.mvc#lesson/SqlInjection.lesson`),
each lesson an HTML fragment of "attack" forms its script submits by AJAX,
often building the body itself (XML for XXE). Before this audit, a scan
crawled one page (`/WebGoat/` is a 404 once signed in) and found nothing.

## What's found

| Lesson | Where | Found as |
|---|---|---|
| SQL Injection (intro) | `SqlInjection/assignment5a`, `attack8`, `attack9`, `attack10` | `inject.sqli` (HSQLDB's errors) |
| SQL Injection (advanced) | `SqlInjectionAdvanced/attack6a` | `inject.sqli` |
| SQL Injection (mitigation) | `SqlInjectionMitigations/servers?column` (ORDER BY), `SqlOnlyInputValidation/attack`, `SqlOnlyInputValidationOnKeywords/attack` | `inject.sqli` |
| Cross-Site Scripting | `CrossSiteScripting/attack5a` (field1), and the SQL lessons' query echoes | `inject.xss.reflected` (HTML in the JSON answer's `output`; the echoes in HSQLDB's errors, cut where its message cuts the statement, come and go between runs: marked "? " in expected.json) |
| XXE | `xxe/simple`, `xxe/blind` (the XML the lesson's script builds) | `inject.xxe` (the parser's error naming a file it tried) |
| Insecure Deserialization | `InsecureDeserialization/task` (token) | `inject.deserialization` (an object answered unlike a broken stream) |
| (Open redirect) | `northstar/go?url` | `inject.redirect.open` |
| Security Misconfiguration | `/WebGoat/actuator` | `app.spring.actuator` |
| Authentication Bypasses | a password change without the current one | `auth.password-change.no-current` |
| Error handling | Spring's stack traces | `http.errors.detailed` |

## Simulated or gated: not a scanner's to find

* **Command Injection**: the lessons run commands only after a safety gate
  (typing "I understand commands will execute").
* **Open Redirect** lessons, **SSRF**, **HTTP Basics**, **Bypass front-end
  restrictions**, **HTML tampering**, the quizzes: they check that the
  answer is the expected one, without redirecting, fetching, or doing it.
* **Path Traversal**'s uploads save a file where the name points: testing
  it writes files (zip slip overwrites one).

## What WebGoat exposes that yawast has no check for

* **JWT lessons**: their tokens come from a sign-in as one of the lesson's
  users (`/JWT/votings/login?user=Tom`) or a button's request; the scan
  never holds one. The weak HMAC secret, `alg: none`, kid and jku
  injection would be found where a token is (`http.jwt`, `http.jwt.forgery`).
* **Predictable session cookies issued by a sign-in** (Hijack a Session's
  `hijack_cookie`, Spoof an Authentication Cookie's `spoof_auth`): the
  session token check samples cookies from visits and from forms with
  nothing to fill in, not from signing in again and again.
* **Stored XSS rendered in the browser** (`CrossSiteScriptingStored`): the
  comments are JSON a script writes into the page (as for Juice Shop).
* **DOM XSS through a Backbone route** (`#test/<param>`): a route in the
  router's `routes: {...}` object, which the route reader doesn't parse.
* **Access control**: IDOR (`IDOR/profile/{userId}`), missing function
  level access control (the hidden admin menu), the password reset links.
* **Cryptography**: encodings, hashing, signatures, timing attacks.
* **Logging**: log spoofing (CRLF into a log), and secrets in the logs.
* **Vulnerable components**: XStream deserialization of a contact (an XML
  body a lesson's script builds, not tried as XStream).
* **Client-side filtering**: all employees' data sent to the browser.
