#!/usr/bin/env python3
"""Sets up the invitation lab: an administrator in each app (siteadmin, or
siteadmin@lab.test, / Siteadmin-pass-12345) who invites. Idempotent."""
import http.cookiejar
import json
import time
import urllib.error
import urllib.parse
import urllib.request

EMAIL, PASSWORD = "siteadmin@lab.test", "Siteadmin-pass-12345"
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(method, url, body=None, headers=None, form=False):
    h = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json", **(headers or {})}
    data = None if body is None else (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
    with opener.open(urllib.request.Request(url, method=method, data=data, headers=h), timeout=30) as r:
        out = r.read()
    try:
        return json.loads(out)
    except ValueError:
        return None


def wait(url):
    for _ in range(100):
        try:
            return call("GET", url)
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            time.sleep(3)
    raise SystemExit(url + " didn't answer")


def once(name, f):
    try:
        f()
        print(name + ": set up")
    except urllib.error.HTTPError as e:
        print(name + ": already set up, or refused:", e.code, e.read()[:200].decode(errors="replace"))


ghost = "http://127.0.0.1:9041/ghost/api/admin"
if not wait(ghost + "/authentication/setup/")["setup"][0]["status"]:
    once("ghost", lambda: call("POST", ghost + "/authentication/setup/", {"setup": [{"name": "Site Admin", "email": EMAIL,
         "password": PASSWORD, "blogTitle": "Invite Lab"}]}, {"Origin": "http://127.0.0.1:9041"}))
wait("http://127.0.0.1:9042/api/health")
print("grafana: set up by its environment")
wait("http://127.0.0.1:9043/api/health")
token = call("GET", "http://127.0.0.1:9043/api/session/properties").get("setup-token")
once("metabase", lambda: call("POST", "http://127.0.0.1:9043/api/setup", {"token": token, "prefs": {"site_name": "Invite Lab",
     "allow_tracking": False}, "user": {"first_name": "Site", "last_name": "Admin", "email": EMAIL, "password": PASSWORD,
     "site_name": "Invite Lab"}}))
wait("http://127.0.0.1:9044/server/health")


def directus():
    """A role that isn't the administrator's: Directus comes with none."""
    base = "http://127.0.0.1:9044"
    auth = {"Authorization": "Bearer " + call("POST", base + "/auth/login", {"email": "siteadmin@example.com",
            "password": PASSWORD})["data"]["access_token"]}
    if not any(r["name"] == "Editor" for r in call("GET", base + "/roles", headers=auth)["data"]):
        call("POST", base + "/roles", {"name": "Editor", "app_access": True}, auth)


once("directus", directus)
wait("http://127.0.0.1:9045/healthz")
print("n8n: set up by its image (admin@vulhub.org / Vulhub123)")
wait("http://127.0.0.1:9046/api/app/about")


def mealie():
    base = "http://127.0.0.1:9046/api"
    auth = {"Authorization": "Bearer " + call("POST", base + "/auth/token", {"username": "changeme@example.com",
            "password": "MyPassword"}, form=True)["access_token"]}
    me = call("GET", base + "/users/self", headers=auth)
    me.update(email=EMAIL, username="siteadmin", fullName="Site Admin")
    call("PUT", base + "/users/password", {"currentPassword": "MyPassword", "newPassword": PASSWORD}, auth)
    call("PUT", base + "/users/" + me["id"], me, auth)


once("mealie", mealie)
