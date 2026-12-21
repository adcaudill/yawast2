#!/usr/bin/env python3
"""Walks a fresh Jira's setup wizard: the manual setup, the built-in
database where there is one (Jira 8) or the lab's PostgreSQL (Jira 10),
Atlassian's published 3-hour timebomb license for testing Jira Software
Data Center (read from their developer page, or a file given with
--key), the admin account (admin / lab-only-password), and no mail.
With --contact-form, it then signs in and turns the Contact Administrators
form on, adding a dummy outgoing mail server the form needs (nothing is
sent). Pass base URL and database name pairs:
setup.py [--key FILE] [--contact-form] http://127.0.0.1:10983=j810 ..."""
import html, http.cookiejar, re, sys, urllib.parse, urllib.request

TIMEBOMB = "https://developer.atlassian.com/platform/marketplace/timebomb-licenses-for-testing-server-apps/"
PASSWORD = "lab-only-password"


def timebomb_key():
    page = urllib.request.urlopen(urllib.request.Request(TIMEBOMB, headers={"User-Agent": "Mozilla/5.0"}), timeout=60).read().decode(errors="ignore")
    i = page.rfind("10 user Jira Software Data Center license")
    return html.unescape(re.search(r'<code class="bash">(.*?)</code>', page[i:], re.S).group(1)).strip()


class Browser:
    def __init__(self, base):
        self.base, self.url, self.page = base, base, ""
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def get(self, p):
        r = self.op.open(urllib.parse.urljoin(self.base + "/", p.lstrip("/")), timeout=300)
        self.url, self.page = r.geturl(), r.read().decode(errors="ignore")

    def post(self, action, data):
        r = urllib.request.Request(urllib.parse.urljoin(self.url, action), data=urllib.parse.urlencode(data).encode(),
                                   headers={"Referer": self.url, "X-Atlassian-Token": "no-check"})
        resp = self.op.open(r, timeout=1200)
        self.url, self.page = resp.geturl(), resp.read().decode(errors="ignore")

    def token(self):
        m = re.search(r'name="atl_token"\s+(?:type="hidden"\s+)?value="([^"]+)"', self.page) or \
            re.search(r'value="([^"]+)"\s+name="atl_token"', self.page)
        return m.group(1) if m else ""

    def form(self):
        fid = re.search(r'<form[^>]*id="([^"]+)"', self.page)
        act = re.search(r'<form[^>]*action="([^"]+)"', self.page, re.S)
        return (fid.group(1) if fid else ""), (act.group(1) if act else "")


def fields(page, form_re):
    """The current values of a form's fields, as a browser would send them."""
    f = re.search(form_re, page, re.S).group(0)
    data = []
    for tag in re.findall(r'<select[^>]*>.*?</select>|<input[^>]*>|<textarea[^>]*>.*?</textarea>', f, re.S):
        n = re.search(r'name="([^"]+)"', tag)
        if not n:
            continue
        n, kind = n.group(1), (re.search(r'type="([^"]+)"', tag) or [0, "text"])[1]
        if tag.startswith("<select"):
            sel = re.search(r'<option[^>]*value="([^"]*)"[^>]*selected|<option[^>]*selected[^>]*value="([^"]*)"', tag)
            v = (sel.group(1) or sel.group(2)) if sel else (re.findall(r'value="([^"]*)"', tag) or [""])[0]
        elif tag.startswith("<textarea"):
            v = html.unescape(re.sub(r"<[^>]+>", "", tag))
        elif kind in ("radio", "checkbox"):
            if "checked" not in tag:
                continue
            v = (re.search(r'value="([^"]*)"', tag) or [0, "on"])[1]
        elif kind in ("submit", "button"):
            continue
        else:
            v = html.unescape((re.search(r'value="([^"]*)"', tag) or [0, ""])[1])
        data.append((n, v))
    return data


def setup(base, db, key):
    b = Browser(base)
    b.get("/")
    for _ in range(14):
        fid, action = b.form()
        step = action or b.url
        if fid == "jira-setup-mode":
            b.post("SetupMode.jspa", {"setupOption": "classic", "atl_token": b.token()})
        elif fid == "jira-setup-database":
            if 'value="internal"' in b.page:
                b.post("SetupDatabase.jspa", {"databaseOption": "internal", "testingConnection": "false", "atl_token": b.token()})
            else:  # no built-in database (Jira 10): the lab's PostgreSQL
                b.post("SetupDatabase.jspa", {"databaseOption": "external", "databaseType": "postgres72", "jdbcHostname": "postgres",
                       "jdbcPort": "5432", "jdbcDatabase": db, "jdbcUsername": "jira", "jdbcPassword": PASSWORD,
                       "schemaName": "public", "testingConnection": "false", "atl_token": b.token()})
        elif "SetupApplicationProperties" in step:
            b.post("SetupApplicationProperties.jspa", {"title": "Jira", "mode": "private", "baseURL": base, "nextStep": "true",
                   "next": "Next", "atl_token": b.token()})
        elif "SetupLicense" in step:
            b.post("SetupLicense.jspa", {"setupLicenseKey": key, "licenseSetupSelector": "existingLicense", "atl_token": b.token()})
        elif "SetupAdminAccount" in step and "already exists" in b.page:
            b.get("/secure/SetupMailNotifications!default.jspa")
        elif "SetupAdminAccount" in step:
            b.post("SetupAdminAccount.jspa", {"fullname": "Lab Admin", "email": "admin@lab.invalid", "username": "admin",
                   "password": PASSWORD, "confirm": PASSWORD, "next": "Next", "atl_token": b.token()})
        elif "SetupMailNotifications" in step:
            b.post("SetupMailNotifications.jspa", {"noemail": "true", "finish": "Finish", "atl_token": b.token()})
        elif fid == "quicksearch" or "Setup" not in step:
            print(f"{base}: set up")
            return
        else:
            raise SystemExit(f"{base}: stuck at {b.url}")
    raise SystemExit(f"{base}: stopped at {b.url}")


def contact_form(base):
    """Signs in, confirms the password (websudo), turns the Contact
    Administrators form on, and adds a dummy SMTP server."""
    b = Browser(base)
    b.post("/login.jsp", {"os_username": "admin", "os_password": PASSWORD, "os_destination": "", "login": "Log In"})
    b.get("/secure/admin/EditApplicationProperties!default.jspa")
    if "webSudoPassword" in b.page:
        b.post("/secure/admin/WebSudoAuthenticate.jspa", {"webSudoPassword": PASSWORD,
               "webSudoDestination": "/secure/admin/EditApplicationProperties!default.jspa", "atl_token": b.token()})
    data = [(n, v) for n, v in fields(b.page, r"<form[^>]*EditApplicationProperties.jspa.*?</form>") if n != "showContactAdministratorsForm"]
    b.post("/secure/admin/EditApplicationProperties.jspa", data + [("showContactAdministratorsForm", "true")])
    b.get("/secure/admin/AddSmtpMailServer!default.jspa")
    smtp = dict(fields(b.page, r"<form[^>]*AddSmtpMailServer.jspa.*?</form>"))
    smtp.update({"name": "lab", "from": "jira@lab.invalid", "prefix": "[JIRA]", "serviceProvider": "custom", "protocol": "smtp",
                 "serverName": "localhost", "port": "25", "timeout": "10000", "add": "Add"})
    b.post("/secure/admin/AddSmtpMailServer.jspa", smtp)
    b.get("/secure/ContactAdministrators!default.jspa")
    print(f"{base}: contact form {'on' if 'id=\"contact-administrators\"' in b.page else 'NOT on'}")


args = sys.argv[1:]
key, contact = None, False
while args and args[0].startswith("--"):
    if args[0] == "--key":
        key, args = open(args[1]).read().strip(), args[2:]
    elif args[0] == "--contact-form":
        contact, args = True, args[1:]
key = key or timebomb_key()
for a in args:
    url, db = a.split("=")
    setup(url.rstrip("/"), db, key)
    if contact:
        contact_form(url.rstrip("/"))
