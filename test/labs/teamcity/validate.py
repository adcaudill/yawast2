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
And, from the login page's version (each 2023 release is affected too):
2026.1.2 reports CVE-2026-63077 and CVE-2026-136858, 2026.1.6
CVE-2026-136858 only, 2026.1.7 nothing; their license screen is the
maintenance page's, accepted through /mnt/do/acceptLicenseAgreement.
Seven servers want more memory than Docker's default VM has: pass a
second argument, 2023 or 2026, to scan one group (started on its own).
Pass yawast's path as the first argument, or have it on PATH."""
import http.cookiejar, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.parse, urllib.request

RULES = ["app.teamcity.cve-2024-27198", "app.teamcity.cve-2024-27199"]
RPC2 = "app.teamcity.cve-2023-42793"
# name, URL, apps.teamcity's findings expected (each also finds the generic one, or none)
TARGETS = [("2023.11.3", "http://127.0.0.1:9241/", RULES), ("2023.11.4", "http://127.0.0.1:9242/", []),
           ("2023.05.3", "http://127.0.0.1:10732/", sorted([RPC2] + RULES)), ("2023.05.4", "http://127.0.0.1:10733/", RULES)]
VER = ["app.teamcity.cve-2026-136858", "app.teamcity.cve-2026-63077"]
BYPASSED = {n for n, _, r in TARGETS if r}  # http.forbidden-bypass finds the same /res/../ there
TARGETS = [(n, u, sorted(r + VER)) for n, u, r in TARGETS] + [
    ("2026.1.2", "http://127.0.0.1:10956/", VER), ("2026.1.6", "http://127.0.0.1:10957/", VER[:1]),
    ("2026.1.7", "http://127.0.0.1:10958/", [])]
GENERIC = "http.forbidden.bypass"

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if len(sys.argv) > 2:
    TARGETS = [t for t in TARGETS if t[0].startswith(sys.argv[2])]
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "login.html", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


def accept_maintenance(url):
    """Accepts the license agreement on the maintenance page (2026), if shown."""
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    try:
        with op.open(url + "mnt/", timeout=30) as r:
            page = r.read().decode()
    except OSError:
        return
    m = re.search(r'name="tc-csrf-token" (?:content|value)="([^"]+)"', page)
    if "acceptLicenseAgreement" not in page:
        return
    req = urllib.request.Request(url + "mnt/do/acceptLicenseAgreement", data=b"", headers={"X-TC-CSRF-Token": m.group(1) if m else ""})
    op.open(req, timeout=30).read()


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
    for n, u, _ in TARGETS:
        if n.startswith("2026"):
            accept_maintenance(u)
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(4)
for u in [u for _, u, _ in TARGETS if u.endswith((":9242/", ":10732/", ":10733/"))]:
    accept_agreement(u)
time.sleep(3)

d = tempfile.mkdtemp()
procs = []
for name, url, rules in TARGETS:
    for check, target, want in (("apps.teamcity", url, rules), ("http.forbidden-bypass", url + "admin/diagnostic.jsp", [GENERIC] if name in BYPASSED else [])):
        out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name + check) + ".json")
        p = subprocess.Popen([yawast, "scan", target, "--checks", "recon.root,discovery.crawl," + check, "--format", "json", "--output", out],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append((f"{name}, {check}", want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] in RULES + VER + [RPC2, GENERIC]})
    good = got == want
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
