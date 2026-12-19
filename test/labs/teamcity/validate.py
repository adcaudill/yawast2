#!/usr/bin/env python3
"""Accepts the license agreement on the lab's fixed TeamCity (a first
start shows it), scans both servers (at once) with apps.teamcity, and
checks: 2023.11.3 reports CVE-2024-27198 (the REST API's server
description through a missing page's jsp parameter) and CVE-2024-27199
(the diagnostics page through /res/../), 2023.11.4 nothing; 2023.05.3
reports CVE-2023-42793 too (an administrator's token path with /RPC2
answered by the REST API), and 2023.05.4 only the 2024 two. Then scans
the diagnostics page itself (it redirects to sign in) with
http.forbidden-bypass, which finds the same /res/../ on 2023.11.3.
Pass yawast's path as the first argument, or have it on PATH."""
import http.cookiejar, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.parse, urllib.request

RULES = ["app.teamcity.cve-2024-27198", "app.teamcity.cve-2024-27199"]
RPC2 = "app.teamcity.cve-2023-42793"
# name, URL, apps.teamcity's findings expected (each also finds the generic one, or none)
TARGETS = [("2023.11.3", "http://127.0.0.1:9241/", RULES), ("2023.11.4", "http://127.0.0.1:9242/", []),
           ("2023.05.3", "http://127.0.0.1:10732/", sorted([RPC2] + RULES)), ("2023.05.4", "http://127.0.0.1:10733/", RULES)]
GENERIC = "http.forbidden.bypass"

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "login.html", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


def accept_agreement(url):
    """Accepts the first start's license agreement, if it's shown."""
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    with op.open(url + "showAgreement.html", timeout=30) as r:
        page = r.read().decode()
    m = re.search(r'name="tc-csrf-token" value="([^"]+)"', page)
    if not m or "accept" not in page:
        return
    data = urllib.parse.urlencode({"tc-csrf-token": m.group(1), "accept": "true", "_accept": "",
                                   "sendUsageStatistics": "false", "_sendUsageStatistics": "", "Continue": "Continue"}).encode()
    req = urllib.request.Request(url + "showAgreement.html", data=data, headers={"X-TC-CSRF-Token": m.group(1)})
    try:
        op.open(req, timeout=30).read()
    except urllib.error.HTTPError as e:
        if e.code != 401:  # accepted: the redirect after it wants a sign-in
            raise


for _ in range(180):  # TeamCity takes a few minutes to start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(4)
for u in ("http://127.0.0.1:9242/", "http://127.0.0.1:10732/", "http://127.0.0.1:10733/"):
    accept_agreement(u)
time.sleep(3)

d = tempfile.mkdtemp()
procs = []
for name, url, rules in TARGETS:
    for check, target, want in (("apps.teamcity", url, rules), ("http.forbidden-bypass", url + "admin/diagnostic.jsp", [GENERIC] if rules else [])):
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name + check) + ".json")
        p = subprocess.Popen([yawast, "scan", target, "--checks", "recon.root,discovery.crawl," + check, "--format", "json", "--output", out],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append((f"{name}, {check}", want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] in RULES + [RPC2, GENERIC]})
    good = got == want
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
