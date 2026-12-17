#!/usr/bin/env python3
"""Scans the lab's Struts servers (at once) with apps.struts and checks:
2.3.30 reports S2-045; the 2.3.34 showcase's actionChain1.action (an action
without a namespace, redirecting) reports S2-057 and not S2-045 (fixed in
2.3.32); 2.5.25 reports nothing. Pass yawast's path as the first argument,
or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

S045, S057 = "app.struts.cve-2017-5638", "app.struts.cve-2018-11776"
TARGETS = [("2.3.30", "http://127.0.0.1:9841/", {S045}),
           ("2.3.34 showcase, actionChain1", "http://127.0.0.1:9842/actionChain1.action", {S057}),
           ("2.5.25", "http://127.0.0.1:9843/", set())]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status < 500
    except urllib.error.HTTPError as e:
        return e.code < 500
    except OSError:
        return False


for _ in range(60):
    if all(up(u.rsplit("/", 1)[0] + "/") for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,discovery.crawl,apps.struts", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    got = {f["rule_id"] for f in rep["findings"] if f["rule_id"].startswith("app.struts.cve")}
    good = got == want
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}{'' if good else f'   <-- want {sorted(want) or 'nothing'}'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
