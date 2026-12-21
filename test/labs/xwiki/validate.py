#!/usr/bin/env python3
"""Scans the lab's XWiki servers (at once) with apps.xwiki-groovy and
checks: 15.5.2 reports CVE-2024-21650 (a registered account's Groovy first
name) as well as the two below, 15.5.3 reports CVE-2025-24893 (SolrSearch) and CVE-2024-31982
(DatabaseSearch), 15.10.10 CVE-2025-24893 only, 15.10.11 nothing; all
certain (Groovy printed a marker and a product). Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

SOLR, DB = "app.xwiki.cve-2025-24893", "app.xwiki.cve-2024-31982"
REG = "app.xwiki.cve-2024-21650"  # apps.xwiki-register, at --level intrusive: an account each
TARGETS = [
    ("15.5.2", "http://127.0.0.1:10164/xwiki/", {SOLR: "certain", DB: "certain", REG: "certain"}),
    ("15.5.3", "http://127.0.0.1:10161/xwiki/", {SOLR: "certain", DB: "certain"}),
    ("15.10.10", "http://127.0.0.1:10162/xwiki/", {SOLR: "certain"}),
    ("15.10.11", "http://127.0.0.1:10163/xwiki/", {}),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "bin/view/Main/", timeout=30) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(120):  # XWiki takes a few minutes to start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(4)
else:
    raise SystemExit("not every XWiki server is up")

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, name + ".json")
    args = [yawast, "scan", url, "--checks", "recon.root,apps.xwiki-groovy,apps.xwiki-register", "--level", "intrusive", "--format", "json", "--output", out]
    procs.append((name, want, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.xwiki")}
    good = got == want
    ok = ok and good
    print(f"{name}: {got or 'nothing'}" + ("" if good else f"   <-- want {want or 'nothing'}"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
