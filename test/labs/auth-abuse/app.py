"""A small site with sign-up, sign-in, and password reset, for the
auth-abuse lab. VULN=1 makes each of these weak; VULN=0, the same site
done right:

- sign-in lockout (5 wrong passwords, 15 minutes): VULN keeps it by
  client address, taken from X-Forwarded-For, and checks the count before
  the password, counting after (a race); done right, it's kept per account
  and counted before the password is checked, under a lock.
- sign-in before the address is confirmed: VULN allows it.
- sign-up with a registered address: VULN says it's taken; done right,
  it answers as for a new one, and emails the owner.
- reset emails: VULN sends any number; done right, three per 20 seconds
  for an address.
- reset links: VULN checks the token, works, then marks it used (a race);
  done right, under a lock.

Mail goes to SMTP_HOST:1025 (Mailpit)."""
import html, http.server, os, secrets, smtplib, threading, time, urllib.parse
from email.message import EmailMessage

VULN = os.environ.get("VULN") == "1"
SMTP = os.environ.get("SMTP_HOST", "mail")
LIMIT, LOCK_FOR = 5, 15 * 60

lock = threading.Lock()
users = {}      # email -> {"pw", "verified"}
confirm = {}    # token -> email
resets = {}     # token -> {"email", "used"}
sessions = {}   # sid -> email
fails = {}      # key -> (count, first time)
asked = {}      # email -> [times reset emails were asked for]


def mail(to, subject, body):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "lab@lab.test", to, subject
    m.set_content(body)
    with smtplib.SMTP(SMTP, 1025) as s:
        s.send_message(m)


def page(title, body):
    return (f"<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{body}"
            '<p><a href="/">Home</a></p></body></html>')


FORMS = {
    "login": '<form method="post" action="/login"><label>Email <input type="email" name="email" autocomplete="username"></label>'
             '<label>Password <input type="password" name="password" autocomplete="current-password"></label>'
             '<button type="submit">Sign in</button></form><p><a href="/forgot">Forgot your password?</a> '
             '<a href="/register">Sign up</a></p>',
    "register": '<form method="post" action="/register"><label>Email <input type="email" name="email" required></label>'
                '<label>Password <input type="password" name="password" autocomplete="new-password" minlength="12" required></label>'
                '<label>Confirm password <input type="password" name="password2" autocomplete="new-password" minlength="12" required></label>'
                '<button type="submit">Sign up</button></form>',
    "forgot": '<form method="post" action="/forgot"><label>Email <input type="email" name="email" required></label>'
              '<button type="submit">Send reset link</button></form>',
}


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

    def redirect(self, to, cookie=None):
        h = [("Location", to)]
        if cookie is not None:
            h.append(("Set-Cookie", cookie))
        self.send(303, "", h)

    def user(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sid" and v in sessions:
                return sessions[v]
        return None

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}

    def base(self):
        return "http://" + self.headers.get("Host", "localhost")

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        me = self.user()
        if u.path == "/":
            links = (f'<p>Signed in as {html.escape(me)}. <a href="/account">Account</a> <a href="/logout">Sign out</a></p>' if me
                     else '<p><a href="/login">Sign in</a> <a href="/register">Sign up</a></p>')
            return self.send(200, page("Home", links))
        if u.path in ("/login", "/register", "/forgot"):
            return self.send(200, page(u.path[1:].title(), FORMS[u.path[1:]]))
        if u.path == "/account":
            if not me:
                return self.redirect("/login")
            return self.send(200, page("Your account", f'<p>Signed in as {html.escape(me)}.</p><a href="/logout">Sign out</a>'))
        if u.path == "/logout":
            for k in [k for k, v in sessions.items() if v == me]:
                sessions.pop(k, None)
            return self.redirect("/login", "sid=; Path=/; Max-Age=0")
        if u.path == "/confirm":
            with lock:
                email = confirm.pop(q.get("token", ""), None)
                if email:
                    users[email]["verified"] = True
            if not email:
                return self.send(200, page("Confirm", "<p>This link is invalid or has expired.</p>"))
            return self.send(200, page("Confirmed", '<p>Your account is confirmed. <a href="/login">Sign in</a></p>'))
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
        f = self.form()
        email = f.get("email", "").strip().lower()
        if u.path == "/register":
            if not email or len(f.get("password", "")) < 12 or f.get("password") != f.get("password2"):
                return self.send(200, page("Register", "<p>Passwords must match and be 12 characters or more.</p>" + FORMS["register"]))
            with lock:
                taken = email in users
                if not taken:
                    users[email] = {"pw": f["password"], "verified": False}
                    t = secrets.token_urlsafe(24)
                    confirm[t] = email
            if taken:
                if VULN:
                    return self.send(200, page("Register", "<p>That email address is already registered.</p>" + FORMS["register"]))
                mail(email, "Someone tried to sign up with your address",
                     "An account already exists for this address. If that was you, sign in, or reset your password.")
            else:
                mail(email, "Confirm your account", f"Confirm your address: {self.base()}/confirm?token={t}")
            return self.send(200, page("Check your email", "<p>Check your email to confirm your account.</p>"))
        if u.path == "/login":
            return self.login(email, f.get("password", ""))
        if u.path == "/forgot":
            now = time.time()
            with lock:
                recent = [t for t in asked.get(email, []) if now - t < 20]
                if not VULN and len(recent) >= 3:
                    return self.send(200, page("Forgot", "<p>Too many requests. Please wait 20 seconds and try again.</p>" + FORMS["forgot"]))
                asked[email] = recent + [now]
                known = email in users
                if known:
                    for r in resets.values():
                        if r["email"] == email:
                            r["used"] = True  # a newer link revokes the older
                    t = secrets.token_urlsafe(24)
                    resets[t] = {"email": email, "used": False}
            if known:
                mail(email, "Reset your password", f"Reset your password: {self.base()}/reset?token={t}")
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
                    users[r["email"]]["pw"] = pw
                    r["used"] = True
            else:
                with lock:
                    r = resets.get(t)
                    ok = bool(r) and not r["used"]
                    if ok:
                        r["used"] = True
                        users[r["email"]]["pw"] = pw
            if not ok:
                return self.send(200, page("Reset", "<p>This link is invalid or has expired.</p>"))
            mail(r["email"], "Your password was changed", "Your password has been changed.")
            return self.redirect("/login?reset=1")
        self.send(404, page("Not found", ""))

    def login(self, email, pw):
        if VULN:
            key = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
        else:
            key = email
        now = time.time()

        def locked():
            n, since = fails.get(key, (0, now))
            return n >= LIMIT and now - since < LOCK_FOR

        if VULN:
            # The count is checked, the password checked (slowly), then
            # the count raised: attempts together all pass the check.
            if locked():
                return self.send(200, page("Sign in", "<p>Too many failed attempts. Try again later.</p>" + FORMS["login"]))
            time.sleep(0.2)
            good = email in users and users[email]["pw"] == pw
            if not good:
                with lock:
                    n, since = fails.get(key, (0, now))
                    fails[key] = (n + 1, since)
        else:
            with lock:
                if locked():
                    return self.send(200, page("Sign in", "<p>Too many failed attempts. Try again later.</p>" + FORMS["login"]))
                good = email in users and users[email]["pw"] == pw
                if not good:
                    n, since = fails.get(key, (0, now))
                    fails[key] = (n + 1, since)
            time.sleep(0.2)
        if not good:
            return self.send(200, page("Sign in", "<p>Wrong email or password.</p>" + FORMS["login"]))
        if not VULN and not users[email]["verified"]:
            return self.send(200, page("Sign in", "<p>Please confirm your email address first.</p>" + FORMS["login"]))
        with lock:
            fails.pop(key, None)
        sid = secrets.token_urlsafe(24)
        sessions[sid] = email
        return self.redirect("/account", f"sid={sid}; Path=/; HttpOnly")

    def log_message(self, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128  # the default, 5, holds back requests sent together


Server(("", 80), App).serve_forever()
