#!/usr/bin/env python3
"""Scans the lab's Langflow servers (at once) with apps.langflow and
checks: 1.2.0 reports CVE-2025-3248 (a decorator's exception, holding a
computed product, returned by /api/v1/validate/code), 1.3.0 nothing (its
version rules the probe out; its endpoint wants an API key); at
--level intrusive, 1.8.1 reports CVE-2026-33017 (a public flow built,
without credentials, with a component raising an exception holding a
product), 1.9.0 nothing; and 1.8.1 and 1.9.0, auto-login on, report
CVE-2026-0770 (validate/code ran a decorator for auto_login's token),
1.2.0 and 1.3.0, auto-login off, don't. Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE, PUBLIC, AUTO = "app.langflow.cve-2025-3248", "app.langflow.cve-2026-33017", "app.langflow.cve-2026-0770"
TARGETS = [("1.2.0", "http://127.0.0.1:9431/", [RULE]), ("1.3.0", "http://127.0.0.1:9432/", []),
           ("1.8.1", "http://127.0.0.1:10847/", [PUBLIC, AUTO]), ("1.9.0", "http://127.0.0.1:10848/", [AUTO])]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "health", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(120):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.langflow", "--level", "intrusive", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] in (RULE, PUBLIC, AUTO)})
    good = got == sorted(vulnerable)
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
