#!/usr/bin/env python3
"""Walks a fresh Bitbucket's setup wizard (the built-in database,
Atlassian's published 3-hour timebomb license for testing Bitbucket Data
Center, read from their developer page or a file given with --key, and the
admin account admin / lab-only-password), then makes a public repository,
LAB/pub, with one commit, through the REST API. Pass base URLs."""
import base64, html, http.cookiejar, json, re, sys, urllib.error, urllib.parse, urllib.request, uuid

TIMEBOMB = "https://developer.atlassian.com/platform/marketplace/timebomb-licenses-for-testing-server-apps/"
PASSWORD = "lab-only-password"


def timebomb_key():
    page = urllib.request.urlopen(urllib.request.Request(TIMEBOMB, headers={"User-Agent": "Mozilla/5.0"}), timeout=60).read().decode(errors="ignore")
    i = page.rfind("10 user Bitbucket Data Center license")
    return html.unescape(re.search(r'<code class="bash">(.*?)</code>', page[i:], re.S).group(1)).strip()


def setup(base, key):
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    r = op.open(base + "/setup", timeout=300)
    url, page = r.geturl(), r.read().decode(errors="ignore")
    for _ in range(8):
        step = re.search(r"name=['\"]step['\"] value=['\"]([^'\"]+)", page)
        step = step.group(1) if step else ""
        token = re.search(r"name=['\"]atl_token['\"] value=['\"]([^'\"]+)", page)
        token = token.group(1) if token else ""
        if step == "database":
            data = {"locale": "en_US", "step": "database", "internal": "true", "type": "postgres", "hostname": "",
                    "port": "5432", "database": "", "username": "", "password": "", "submit": "Next"}
        elif step == "settings":
            data = {"step": "settings", "applicationTitle": "Bitbucket", "baseUrl": base, "license-type": "true",
                    "license": key, "licenseDisplay": key, "submit": "Next"}
        elif step == "user":
            data = {"step": "user", "username": "admin", "fullname": "Lab Admin", "email": "admin@lab.invalid",
                    "password": PASSWORD, "confirmPassword": PASSWORD, "skipJira": "Go to Bitbucket", "submit": "Go to Bitbucket"}
        elif "/setup" not in url:
            print(f"{base}: set up")
            return
        else:
            raise SystemExit(f"{base}: stuck at {url}")
        data["atl_token"] = token
        req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), headers={"Referer": url, "X-Atlassian-Token": "no-check"})
        r = op.open(req, timeout=1200)
        url, page = r.geturl(), r.read().decode(errors="ignore")
    raise SystemExit(f"{base}: stopped at {url}")


def api(base, method, path, body=None, form=None):
    headers = {"X-Atlassian-Token": "no-check", "Authorization": "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode()}
    data = None
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    if form is not None:
        b = uuid.uuid4().hex
        data = "".join(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in form.items()).encode() + f"--{b}--\r\n".encode()
        headers["Content-Type"] = f"multipart/form-data; boundary={b}"
    try:
        return urllib.request.urlopen(urllib.request.Request(base + path, data=data, method=method, headers=headers), timeout=120).status
    except urllib.error.HTTPError as e:
        return e.code


def public_repository(base):
    api(base, "POST", "/rest/api/latest/projects", {"key": "LAB", "name": "Lab"})
    api(base, "POST", "/rest/api/latest/projects/LAB/repos", {"name": "pub", "scmId": "git"})
    api(base, "PUT", "/rest/api/latest/projects/LAB/repos/pub", {"public": True})
    api(base, "PUT", "/rest/api/latest/projects/LAB/repos/pub/browse/README.md",
        form={"content": "lab repository", "message": "lab", "branch": "master"})
    try:
        listed = json.load(urllib.request.urlopen(base + "/rest/api/latest/repos?limit=5", timeout=60))
        print(f"{base}: public repositories {[v['slug'] for v in listed['values']]}")
    except urllib.error.HTTPError as e:  # Bitbucket 9: public access is off by default
        print(f"{base}: anonymous users can't list repositories ({e.code})")


args = sys.argv[1:]
key = None
if args[:1] == ["--key"]:
    key, args = open(args[1]).read().strip(), args[2:]
key = key or timebomb_key()
for a in args:
    setup(a.rstrip("/"), key)
    public_repository(a.rstrip("/"))
