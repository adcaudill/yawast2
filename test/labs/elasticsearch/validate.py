#!/usr/bin/env python3
"""Indexes one document in each of the lab's Elasticsearch nodes (script
fields run on search hits), scans them (at once) with
apps.elasticsearch-scripting, and checks: 1.1.1 reports CVE-2014-3120 (an
MVEL product), 1.4.2 CVE-2015-1427 (Groovy reflection past the sandbox),
1.6.0 nothing. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

TARGETS = [("1.1.1", "http://127.0.0.1:9971/", {"app.elasticsearch.cve-2014-3120"}),
           ("1.4.2", "http://127.0.0.1:9972/", {"app.elasticsearch.cve-2015-1427"}),
           ("1.6.0", "http://127.0.0.1:9973/", set())]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def request(url, data=None):
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read()


for _ in range(60):
    try:
        for _, u, _ in TARGETS:
            request(u)
        break
    except OSError:
        time.sleep(2)
for _, u, _ in TARGETS:
    request(u + "lab/doc/1?refresh=true", b'{"name":"yawast lab"}')

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, name + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.elasticsearch*", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = {f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.elasticsearch")}
    good = got == want
    ok = ok and good
    print(f"{name}: {sorted(got) or 'nothing'}{'' if good else f'   <-- want {sorted(want) or 'nothing'}'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
