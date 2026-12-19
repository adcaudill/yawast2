#!/usr/bin/env python3
"""Scans the lab's Shiro apps (at once) with apps.shiro-bypass and checks:
Shiro 1.5.1 reports CVE-2020-1957 (/admin/settings, which redirects to
sign in, served as /yawast/..;/admin/settings); 1.5.2 reports nothing;
vulhub's 1.0.0 app reports CVE-2010-3863 (/admin served as /./admin), and
not CVE-2020-1957.
http.forbidden-bypass finds both too, on the same pages.
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE, DOT = "app.shiro.cve-2020-1957", "app.shiro.cve-2010-3863"
# http.forbidden-bypass finds both too (/yw/..;/ and /./).
GENERIC = "http.forbidden.bypass"
TARGETS = [("1.5.1", "http://127.0.0.1:9951/", {RULE}), ("1.5.2", "http://127.0.0.1:9952/", set()),
           # vulhub's 1.0.0 app links nothing: the scan starts at its /admin.
           ("1.0.0", "http://127.0.0.1:9953/admin", {DOT})]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(90):
    if all(up(u.rsplit("/", 1)[0] + "/") for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, name + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,discovery.crawl,apps.shiro*,http.forbidden-bypass", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] in (RULE, DOT, GENERIC)})
    good = got == sorted(want | ({GENERIC} if want else set()))
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
