#!/usr/bin/env python3
"""Sets up the real applications in the lab once they're up: Gogs (install,
an account, a public repository and an issue), and DVWA (its database).
Idempotent enough to run again. Credentials are lab-only."""
import http.cookiejar, re, sys, time, urllib.parse, urllib.request


class Session:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def get(self, url):
        try:
            r = self.o.open(url, timeout=30)
            return r.geturl(), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return url, e.read().decode("utf-8", "replace")

    def post(self, url, data):
        try:
            r = self.o.open(urllib.request.Request(url, data=urllib.parse.urlencode(data).encode()), timeout=60)
            return r.geturl(), r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return url, e.code, e.read().decode("utf-8", "replace")


def csrf(body, name="_csrf"):
    m = re.search(r'name=["\']%s["\'] (?:content|value)=["\']([^"\']+)["\']' % name, body)
    return m.group(1) if m else ""


def gogs(base="http://127.0.0.1:8664"):
    s = Session()
    u, body = s.get(base + "/")
    if "/install" in u:
        s.post(base + "/install", {
            "_csrf": csrf(body), "db_type": "SQLite3", "db_path": "/app/gogs/data/gogs.db", "app_name": "Gogs lab",
            "repo_root_path": "/data/git/gogs-repositories", "run_user": "git", "domain": "localhost", "ssh_port": "22",
            "http_port": "3000", "app_url": base + "/", "log_root_path": "/app/gogs/log",
            "admin_name": "labowner", "admin_passwd": "lab-owner-pass", "admin_confirm_passwd": "lab-owner-pass",
            "admin_email": "labowner@example.org"})
        time.sleep(3)
    s = Session()
    _, body = s.get(base + "/user/login")
    s.post(base + "/user/login", {"_csrf": csrf(body), "user_name": "labowner", "password": "lab-owner-pass"})
    u, body = s.get(base + "/labowner/demo")
    if "Page Not Found" in body or "404" in body[:2000]:
        _, body = s.get(base + "/repo/create")
        uid = re.search(r'name="user_id" value="(\d+)"', body)
        s.post(base + "/repo/create", {"_csrf": csrf(body), "user_id": uid.group(1) if uid else "1",
                                       "repo_name": "demo", "description": "lab", "auto_init": "on",
                                       "readme": "Default"})
        _, body = s.get(base + "/labowner/demo/issues/new")
        s.post(base + "/labowner/demo/issues/new", {"_csrf": csrf(body), "title": "A first issue", "content": "Lab."})
    _, body = s.get(base + "/labowner/demo/issues")
    print("gogs:", "ok" if "A first issue" in body else "issue not found")


def dvwa(base="http://127.0.0.1:8663"):
    s = Session()
    _, body = s.get(base + "/login.php")
    s.post(base + "/login.php", {"user_token": csrf(body, "user_token"), "username": "admin", "password": "password", "Login": "Login"})
    _, body = s.get(base + "/setup.php")
    _, _, body = s.post(base + "/setup.php", {"user_token": csrf(body, "user_token"), "create_db": "Create / Reset Database"})
    print("dvwa:", "ok" if "Database has been created" in body else "database not created")


def mantis(base="http://127.0.0.1:8665"):
    s = Session()
    _, body = s.get(base + "/admin/install.php")
    if 'name="install"' in body:
        _, _, body = s.post(base + "/admin/install.php", {
            "install": "2", "db_type": "mysqli", "hostname": "mantis-db", "db_username": "mantis",
            "db_password": "mantis-lab", "database_name": "bugtracker", "admin_username": "", "admin_password": "",
            "db_table_prefix": "mantis", "db_table_plugin_prefix": "plugin", "db_table_suffix": "_table",
            "timezone": "UTC", "go": "Install/Upgrade Database"})
        time.sleep(2)
    # The installer's default administrator: administrator / root.
    s = Session()
    _, body = s.get(base + "/login_page.php")
    u, _, body = s.post(base + "/login.php", {"username": "administrator", "password": "root"})
    print("mantis:", "ok" if "logout_page.php" in body or "my_view_page" in u else "sign-in failed: " + u)
    # yawast's browser sign-in needs a username and a password on one page;
    # MantisBT asks for them on two: scan with this cookie (--cookie).
    with open(__import__("os").path.join(__import__("os").path.dirname(__file__), "mantis-cookie.txt"), "w") as f:
        f.write("; ".join(c.name + "=" + c.value for c in s.jar if c.name.startswith("MANTIS")))


if __name__ == "__main__":
    for name in sys.argv[1:] or ["gogs", "dvwa", "mantis"]:
        globals()[name]()
