"""A small site with sign-up, sign-in, password reset, account settings,
and second factors, for the auth-abuse lab. VULN=1 makes each of these
weak; VULN=0, the same site done right:

- sign-in lockout (5 wrong passwords, 15 minutes): VULN keeps it by client
  address, taken from X-Forwarded-For, and checks the count before the
  password, counting after (a race); done right, it's kept per account and
  counted before the password is checked, under a lock.
- sign-in before the address is confirmed: VULN allows it.
- sign-up with a registered address: VULN says it's taken; done right, it
  answers as for a new one, and emails the owner. VULN compares addresses
  with their case, so SCAN@X is a new account; done right, without.
- the name given at sign-up goes into the confirmation email: VULN as it
  was typed; done right, escaped.
- reset emails: VULN sends any number; done right, three per 20 seconds.
- reset links: VULN checks the token, works, then marks it used (a race);
  done right, under a lock.
- next= on the sign-in page: VULN goes anywhere; done right, only to a path
  on the site.
- changing the account's address: VULN takes the new one at once; done
  right, once a link sent to it is followed. Both tell the old address.
- EMAILCODE=1: after the password, a code is emailed and asked for. VULN
  takes any number of wrong codes, a used code, one emailed for another
  sign-in, and one "send another" replaced, and has the code in the
  prompt's page; done right, ten wrong codes lock the account's sign-in,
  and a code is good once, for its own sign-in, until the next is sent.
- an authenticator app (TOTP) and recovery codes, set up from
  /account/security: VULN checks a code, then records it used a moment
  later (a race); done right, under a lock.
- the code step: VULN signs in without a code field, and signs in the
  account the form names; done right, neither.
- the session ID: VULN keeps the one from before the code; done right, a
  new one.
- the security page: VULN works before the code, sets an app up without the
  password, turns it on with a wrong code, keeps other sessions and the old
  recovery codes, and removes the app with any password; done right, none.
- "Remember this device": VULN's cookie is good for any account, and after
  a new password; done right, for its account and password.
- /api/me: VULN takes HTTP Basic, and tokens /api/login gives for the
  password alone; done right, /api/login refuses accounts with an app.
- LATELIMIT=1 (with VULN): ten wrong codes lock the account, counted a
  moment after they're checked, and by X-Forwarded-For.

Mail goes to SMTP_HOST:1025 (Mailpit)."""
import base64, hashlib, hmac, html, http.server, json, os, secrets, smtplib, struct, threading, time, urllib.parse
from email.message import EmailMessage

VULN = os.environ.get("VULN") == "1"
EMAILCODE = os.environ.get("EMAILCODE") == "1"
LATELIMIT = os.environ.get("LATELIMIT") == "1"
SMTP = os.environ.get("SMTP_HOST", "mail")
LIMIT, LOCK_FOR = 5, 15 * 60

lock = threading.Lock()
users = {}      # address key -> {"email", "pw", "verified", "name", "totp", "last_step", "recovery"}
confirm = {}    # token -> address key
resets = {}     # token -> {"key", "used"}
emails = {}     # token -> (address key, new address): address changes waiting for their link
sessions = {}   # sid -> address key
pending = {}    # pre-session -> {"key", "code" (emailed) or None (authenticator), "wrong"}
used_codes = {} # address key -> emailed codes used or replaced
code_fails = {} # address key (LATELIMIT: and client address) -> wrong codes in a row
devices = {}    # token -> (address key, password): remembered devices
tokens = {}     # API token -> address key
fails = {}      # lockout key -> (count, first time)
asked = {}      # address -> [times reset emails were asked for]


def key(email):
    email = email.strip()
    return email if VULN else email.lower()


def mail(to, subject, text, html_body=None):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "lab@lab.test", to, subject
    m.set_content(text)
    if html_body:
        m.add_alternative(html_body, subtype="html")
    with smtplib.SMTP(SMTP, 1025) as s:
        s.send_message(m)


def page(title, body):
    return (f"<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{body}"
            '<p><a href="/">Home</a></p></body></html>')


def totp_at(secret, step):
    mac = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    o = mac[-1] & 15
    return "%06d" % ((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def login_form(nxt=""):
    return ('<form method="post" action="/login"><input type="hidden" name="next" value="' + html.escape(nxt, quote=True) + '">'
            '<label>Email <input type="email" name="email" autocomplete="username"></label>'
            '<label>Password <input type="password" name="password" autocomplete="current-password"></label>'
            '<button type="submit">Sign in</button></form><p><a href="/forgot">Forgot your password?</a> '
            '<a href="/register">Sign up</a></p>')


CODE_FORM = ('<form method="post" action="/login/code"><label>Code <input name="code" autocomplete="one-time-code" '
             'inputmode="numeric"></label><label><input type="checkbox" name="remember" value="1"> Remember this device for 30 days</label>'
             '<button type="submit">Verify</button></form>')
RESEND = '<form method="post" action="/login/resend"><button type="submit">Send another code</button></form>'
CODE_LIMIT = 10
FORMS = {
    "register": '<form method="post" action="/register"><label>Name <input name="name" autocomplete="name"></label>'
                '<label>Email <input type="email" name="email" required></label>'
                '<label>Password <input type="password" name="password" autocomplete="new-password" minlength="12" required></label>'
                '<label>Confirm password <input type="password" name="password2" autocomplete="new-password" minlength="12" required></label>'
                '<button type="submit">Sign up</button></form>',
    "forgot": '<form method="post" action="/forgot"><label>Email <input type="email" name="email" required></label>'
              '<button type="submit">Send reset link</button></form>',
}


def safe_next(nxt):
    if not nxt:
        return "/account"
    if VULN:
        return nxt
    return nxt if nxt.startswith("/") and not nxt.startswith("//") and not nxt.startswith("/\\") else "/account"


class App(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send(self, status, body="", headers=()):
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def redirect(self, to, cookies=()):
        self.send(303, "", [("Location", to)] + [("Set-Cookie", c) for c in cookies])

    def cookie(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return None

    def half(self):
        """Who is at the code prompt, where that's enough (VULN)."""
        p = pending.get(self.cookie("sid") or "")
        return p["key"] if VULN and p else None

    def user(self):
        return sessions.get(self.cookie("sid") or "")

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}

    def base(self):
        return "http://" + self.headers.get("Host", "localhost")

    def signed_in(self, k, nxt, sid=None, more=()):
        sid = sid or secrets.token_urlsafe(24)
        sessions[sid] = k
        return self.redirect(safe_next(nxt), [f"sid={sid}; Path=/; HttpOnly", *more])

    def json(self, status, doc):
        b = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def api_user(self):
        a = self.headers.get("Authorization", "")
        if a.startswith("Bearer "):
            return tokens.get(a[7:])
        if VULN and a.startswith("Basic "):
            try:
                name, _, pw = base64.b64decode(a[6:]).decode().partition(":")
            except ValueError:
                return None
            k = key(name)
            return k if k in users and users[k]["pw"] == pw else None
        return self.user()

    def code_form(self):
        p = pending.get(self.cookie("sid") or "")
        f = CODE_FORM
        if p and p["code"] is not None:
            f += RESEND
            if VULN:
                f += f'<script>window.debug = {{"code": "{p["code"]}"}}</script>'
        elif p and VULN:
            f = f.replace("<label>", f'<input type="hidden" name="user" value="{html.escape(p["key"], quote=True)}"><label>', 1)
        return f

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        me = self.user()
        if u.path == "/":
            links = ('<p>Signed in. <a href="/account">Account</a> <a href="/logout">Sign out</a></p>' if me
                     else '<p><a href="/login">Sign in</a> <a href="/register">Sign up</a></p>')
            return self.send(200, page("Home", links))
        if u.path == "/login":
            return self.send(200, page("Sign in", login_form(q.get("next", ""))))
        if u.path in ("/register", "/forgot"):
            return self.send(200, page(u.path[1:].title(), FORMS[u.path[1:]]))
        if u.path == "/login/code":
            return self.send(200, page("Enter your code", self.code_form()))
        if u.path == "/account":
            if not me:
                return self.redirect("/login?next=/account")
            return self.send(200, page("Your account", f'<p>Signed in as {html.escape(users[me]["email"])}.</p>'
                '<p><a href="/settings">Settings</a> <a href="/account/security">Security</a> <a href="/logout">Sign out</a></p>'))
        if u.path == "/settings":
            if not me:
                return self.redirect("/login?next=/settings")
            return self.send(200, page("Settings",
                '<form method="post" action="/account/email"><label>Email <input type="email" name="email" value="'
                + html.escape(users[me]["email"], quote=True) + '"></label><label>Current password <input type="password" '
                'name="current" autocomplete="current-password"></label><button type="submit">Save</button></form>'))
        if u.path == "/api/me":
            k = self.api_user()
            return self.json(200, {"email": users[k]["email"], "plan": "free"}) if k in users else self.json(401, {"error": "sign in"})
        if u.path == "/account/security":
            me = me or self.half()
            if not me:
                return self.redirect("/login?next=/account/security")
            if users[me].get("totp"):
                return self.send(200, page("Security", "<p>Two-factor authentication is on.</p>"
                    '<form method="post" action="/account/security/disable"><label>Password <input type="password" name="password">'
                    '</label><button type="submit">Disable two-factor authentication</button></form>'
                    '<section><h2>Recovery codes</h2><form method="post" action="/account/security/renew">'
                    '<button type="submit">Generate new recovery codes</button></form></section>'))
            return self.send(200, page("Security", '<p>Two-factor authentication is off.</p><form method="post" '
                'action="/account/security/start"><button type="submit">Enable two-factor authentication</button></form>'))
        if u.path == "/logout":
            for k in [k for k, v in sessions.items() if v == me]:
                sessions.pop(k, None)
            return self.redirect("/login", ["sid=; Path=/; Max-Age=0"])
        if u.path == "/confirm":
            with lock:
                k = confirm.pop(q.get("token", ""), None)
                if k:
                    users[k]["verified"] = True
            if not k:
                return self.send(200, page("Confirm", "<p>This link is invalid or has expired.</p>"))
            return self.send(200, page("Confirmed", '<p>Your account is confirmed. <a href="/login">Sign in</a></p>'))
        if u.path == "/account/email/confirm":
            old = None
            with lock:
                change = emails.pop(q.get("token", ""), None)
                if change and change[0] in users:
                    old_key, new = change
                    users[key(new)] = users.pop(old_key)
                    old, users[key(new)]["email"] = users[key(new)]["email"], new
                    for s, v in list(sessions.items()):
                        if v == old_key:
                            sessions[s] = key(new)
            if not old:
                return self.send(200, page("Confirm", "<p>This link is invalid or has expired.</p>"))
            mail(old, "Your email address was changed", f"Your account's email address was changed to {new}. Not you? Contact us.")
            return self.send(200, page("Confirmed", "<p>Your new email address is confirmed.</p>"))
        if u.path == "/reset":
            t = q.get("token", "")
            r = resets.get(t)
            if not r or r["used"]:
                return self.send(200, page("Reset", "<p>This link is invalid or has expired.</p>"))
            return self.send(200, page("Choose a new password",
                '<form method="post" action="/reset"><input type="hidden" name="token" value="' + html.escape(t) + '">'
                '<label>New password <input type="password" name="password" autocomplete="new-password" minlength="12" required></label>'
                '<label>Confirm <input type="password" name="password2" autocomplete="new-password" minlength="12" required></label>'
                '<button type="submit">Set password</button></form>'))
        self.send(404, page("Not found", ""))

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/api/login":
            try:
                f = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                k = key(str(f.get("email") or f.get("username") or ""))
            except (ValueError, AttributeError):
                return self.json(400, {"error": "bad request"})
            if k not in users or users[k]["pw"] != f.get("password") or ((users[k].get("totp") or EMAILCODE) and not VULN):
                return self.json(401, {"error": "refused"})
            t = secrets.token_urlsafe(24)
            tokens[t] = k
            return self.json(200, {"access_token": t})
        f = self.form()
        email = f.get("email", "").strip()
        me = self.user()
        if u.path == "/register":
            if not email or len(f.get("password", "")) < 12 or f.get("password") != f.get("password2"):
                return self.send(200, page("Register", "<p>Passwords must match and be 12 characters or more.</p>" + FORMS["register"]))
            k = key(email)
            with lock:
                taken = k in users
                if not taken:
                    users[k] = {"email": email, "pw": f["password"], "verified": False, "name": f.get("name", "")}
                    t = secrets.token_urlsafe(24)
                    confirm[t] = k
            if taken:
                if VULN:
                    return self.send(200, page("Register", "<p>That email address is already registered.</p>" + FORMS["register"]))
                mail(email, "Someone tried to sign up with your address",
                     "An account already exists for this address. If that was you, sign in, or reset your password.")
            else:
                name = f.get("name", "") or "there"
                shown = name if VULN else html.escape(name)
                link = f"{self.base()}/confirm?token={t}"
                mail(email, "Confirm your account", f"Hello {name}, confirm your address: {link}",
                     f'<p>Hello {shown},</p><p><a href="{link}">Confirm your address</a></p>')
            return self.send(200, page("Check your email", "<p>Check your email to confirm your account.</p>"))
        if u.path == "/login":
            return self.login(email, f.get("password", ""), f.get("next", ""))
        if u.path == "/login/code":
            return self.code(f)
        if u.path == "/login/resend":
            p = pending.get(self.cookie("sid") or "")
            if p and p["code"] is not None:
                used_codes.setdefault(p["key"], set()).add(p["code"])
                p["code"] = "%06d" % secrets.randbelow(1000000)
                mail(users[p["key"]]["email"], "Your sign-in code", f"Your sign-in code is {p['code']}. It expires in 10 minutes.")
            return self.redirect("/login/code")
        if u.path in ("/account/security/disable", "/account/security/renew"):
            me = me or self.half()
            if not me or not users[me].get("totp"):
                return self.redirect("/login")
            if u.path.endswith("disable"):
                if not VULN and f.get("password") != users[me]["pw"]:
                    return self.send(200, page("Security", "<p>Wrong password.</p>"))
                users[me].pop("totp", None)
                return self.send(200, page("Security", "<p>Two-factor authentication is off.</p>"))
            codes = {"%05d-%05d" % (secrets.randbelow(100000), secrets.randbelow(100000)) for _ in range(8)}
            with lock:
                users[me]["recovery"] = codes | (users[me]["recovery"] if VULN else set())
            return self.send(200, page("Security", "<h2>Recovery codes</h2><p>Keep these new recovery codes somewhere safe.</p><ul>"
                + "".join(f"<li>{c}</li>" for c in codes) + "</ul>"))
        if u.path == "/account/email":
            if not me:
                return self.redirect("/login")
            new = f.get("email", "").strip()
            if not new or f.get("current") != users[me]["pw"]:
                return self.send(200, page("Settings", "<p>Your current password is needed.</p>"))
            old = users[me]["email"]
            if VULN:
                with lock:
                    users[key(new)] = users.pop(me)
                    users[key(new)]["email"] = new
                    for s, v in list(sessions.items()):
                        if v == me:
                            sessions[s] = key(new)
                mail(old, "Your email address was changed", f"Your account's email address was changed to {new}. Not you? Contact us.")
                return self.send(200, page("Settings", "<p>Saved.</p>"))
            t = secrets.token_urlsafe(24)
            emails[t] = (me, new)
            link = f"{self.base()}/account/email/confirm?token={t}"
            mail(new, "Confirm your new email address", f"Confirm this address: {link}", f'<p><a href="{link}">Confirm this address</a></p>')
            return self.send(200, page("Settings", "<p>Saved. Check your new email address for a link to confirm it.</p>"))
        if u.path == "/account/security/start":
            if not me:
                return self.redirect("/login")
            if not VULN and f.get("password") != users[me]["pw"]:
                return self.send(200, page("Confirm your password", '<form method="post" action="/account/security/start">'
                    '<label>Password <input type="password" name="password"></label><button type="submit">Confirm</button></form>'))
            raw = secrets.token_bytes(20)
            users[me]["pending_totp"] = raw
            k = base64.b32encode(raw).decode().rstrip("=")
            grouped = " ".join(k[i:i + 4] for i in range(0, len(k), 4))
            return self.send(200, page("Set up your authenticator app",
                f"<p>Can't scan a QR code? Enter this key in your app: <code>{grouped}</code></p>"
                '<form method="post" action="/account/security/totp"><label>Code from the app <input name="otp" '
                'inputmode="numeric" maxlength="6"></label><button type="submit">Verify and enable</button></form>'))
        if u.path == "/account/security/totp":
            if not me:
                return self.redirect("/login")
            raw = users[me].get("pending_totp")
            step = int(time.time() // 30)
            if not raw or not VULN and f.get("otp", "") not in (totp_at(raw, step + d) for d in (-1, 0, 1)):
                return self.send(200, page("Set up your authenticator app", "<p>That code didn't work.</p>"))
            codes = ["%05d-%05d" % (secrets.randbelow(100000), secrets.randbelow(100000)) for _ in range(8)]
            with lock:
                users[me].update(totp=raw, last_step=step, recovery=set(codes))
                users[me].pop("pending_totp", None)
                if not VULN:  # sessions from before end
                    for s in [s for s, v in sessions.items() if v == me and s != self.cookie("sid")]:
                        sessions.pop(s, None)
            return self.send(200, page("Security", "<p>Two-factor authentication is enabled.</p><h2>Recovery codes</h2>"
                "<p>Keep these somewhere safe. Each works once.</p><ul>" + "".join(f"<li>{c}</li>" for c in codes) + "</ul>"))
        if u.path == "/forgot":
            now = time.time()
            with lock:
                recent = [t for t in asked.get(email, []) if now - t < 20]
                if not VULN and len(recent) >= 3:
                    return self.send(200, page("Forgot", "<p>Too many requests. Please wait 20 seconds and try again.</p>" + FORMS["forgot"]))
                asked[email] = recent + [now]
                k = key(email)
                known = k in users
                if known:
                    for r in resets.values():
                        if r["key"] == k:
                            r["used"] = True  # a newer link revokes the older
                    t = secrets.token_urlsafe(24)
                    resets[t] = {"key": k, "used": False}
            if known:
                mail(users[k]["email"], "Reset your password", f"Reset your password: {self.base()}/reset?token={t}")
            return self.send(200, page("Check your email",
                "<p>If that address has an account, we've emailed a link to reset your password.</p>"))
        if u.path == "/reset":
            t, pw = f.get("token", ""), f.get("password", "")
            if len(pw) < 12 or pw != f.get("password2"):
                return self.send(200, page("Reset", "<p>Passwords must match and be 12 characters or more.</p>"))
            if VULN:
                r = resets.get(t)
                ok = bool(r) and not r["used"]
                if ok:
                    time.sleep(0.2)  # work between the check and the update
                    users[r["key"]]["pw"] = pw
                    r["used"] = True
            else:
                with lock:
                    r = resets.get(t)
                    ok = bool(r) and not r["used"]
                    if ok:
                        r["used"] = True
                        users[r["key"]]["pw"] = pw
            if not ok:
                return self.send(200, page("Reset", "<p>This link is invalid or has expired.</p>"))
            mail(users[r["key"]]["email"], "Your password was changed", "Your password has been changed.")
            return self.redirect("/login?reset=1")
        self.send(404, page("Not found", ""))

    def login(self, email, pw, nxt):
        k = key(email)
        if VULN:
            lk = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
        else:
            lk = k
        now = time.time()

        def locked():
            n, since = fails.get(lk, (0, now))
            return n >= LIMIT and now - since < LOCK_FOR

        if VULN:
            # The count is checked, the password checked (slowly), then
            # the count raised: attempts together all pass the check.
            if locked():
                return self.send(200, page("Sign in", "<p>Too many failed attempts. Try again later.</p>" + login_form(nxt)))
            time.sleep(0.2)
            good = k in users and users[k]["pw"] == pw
            if not good:
                with lock:
                    n, since = fails.get(lk, (0, now))
                    fails[lk] = (n + 1, since)
        else:
            with lock:
                if locked():
                    return self.send(200, page("Sign in", "<p>Too many failed attempts. Try again later.</p>" + login_form(nxt)))
                good = k in users and users[k]["pw"] == pw
                if not good:
                    n, since = fails.get(lk, (0, now))
                    fails[lk] = (n + 1, since)
            time.sleep(0.2)
        if not good:
            return self.send(200, page("Sign in", "<p>Wrong email or password.</p>" + login_form(nxt)))
        if not VULN and not users[k]["verified"]:
            return self.send(200, page("Sign in", "<p>Please confirm your email address first.</p>" + login_form(nxt)))
        with lock:
            fails.pop(lk, None)
        d = devices.get(self.cookie("device") or "")
        remembered = d and (VULN or d == (k, users[k]["pw"]))
        if (users[k].get("totp") or EMAILCODE) and not remembered:
            if EMAILCODE and not VULN and code_fails.get(k, 0) >= CODE_LIMIT:
                return self.send(200, page("Sign in", "<p>Your account is locked after too many wrong codes.</p>" + login_form(nxt)))
            pre = secrets.token_urlsafe(24)
            code = None
            if not users[k].get("totp"):
                code = "%06d" % secrets.randbelow(1000000)
                mail(users[k]["email"], "Your sign-in code", f"Your sign-in code is {code}. It expires in 10 minutes.")
            pending[pre] = {"key": k, "code": code, "wrong": 0, "next": nxt}
            return self.redirect("/login/code", [f"sid={pre}; Path=/; HttpOnly"])
        return self.signed_in(k, nxt)

    def code(self, f):
        pre = self.cookie("sid") or ""
        p = pending.get(pre)
        if not p:
            return self.send(200, page("Sign in", "<p>Sign in first.</p>" + login_form()))
        k, code = p["key"], f.get("code", "").strip()
        u = users.get(k)

        def done(k):
            pending.pop(pre, None)
            more = []
            if f.get("remember"):
                t = secrets.token_urlsafe(24)
                devices[t] = (k, users[k]["pw"])
                more = [f"device={t}; Path=/; HttpOnly"]
            return self.signed_in(k, p["next"], pre if VULN else None, more)

        def again():
            return self.send(200, page("Enter your code", "<p>That code didn't work.</p>" + self.code_form()))

        if p["code"] is not None:  # an emailed code
            good = code == p["code"]
            if VULN:
                good = good or code in used_codes.get(k, ()) or any(code == x["code"] for x in pending.values() if x["key"] == k)
            if good:
                used_codes.setdefault(k, set()).add(code)
                code_fails.pop(k, None)
                return done(k)
            if not VULN:
                with lock:
                    code_fails[k] = code_fails.get(k, 0) + 1
                    if code_fails[k] >= CODE_LIMIT:
                        for x in [x for x, v in pending.items() if v["key"] == k]:
                            pending.pop(x)
                        return self.send(200, page("Sign in", "<p>Your account is locked after too many wrong codes.</p>" + login_form()))
            return again()
        ck = (k, self.headers.get("X-Forwarded-For", "")) if LATELIMIT else k
        if (LATELIMIT or not VULN) and code_fails.get(ck, 0) >= CODE_LIMIT:
            return again()
        if VULN and not LATELIMIT and "code" not in f and "remember" not in f:
            return done(k)  # nothing to check, so nothing wrong
        if not self.totp_ok(u, code):
            if LATELIMIT:
                time.sleep(0.5)
            with lock:
                code_fails[ck] = code_fails.get(ck, 0) + 1
            return again()
        code_fails.pop(ck, None)
        return done(f["user"] if VULN and f.get("user") in users else k)

    def totp_ok(self, u, code):
        """An authenticator code (once per step) or a recovery code (once)."""
        step = int(time.time() // 30)

        def check():
            if code in u["recovery"]:
                return "recovery", None
            for d in (-1, 0, 1):
                if step + d > u["last_step"] and totp_at(u["totp"], step + d) == code:
                    return "totp", step + d
            return None, None

        if VULN:
            kind, s = check()  # checked, then recorded after a pause
            if not kind:
                return False
            time.sleep(0.2)
            with lock:
                if kind == "recovery":
                    u["recovery"].discard(code)
                else:
                    u["last_step"] = max(u["last_step"], s)
            return True
        with lock:
            kind, s = check()
            if kind == "recovery":
                u["recovery"].discard(code)
            elif kind == "totp":
                u["last_step"] = s
            return kind is not None

    def log_message(self, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128  # the default, 5, holds back requests sent together


Server(("", 80), App).serve_forever()
