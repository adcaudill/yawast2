#!/usr/bin/env python3
"""Scans the lab's Vite dev servers (at once) with apps.vite-files and
checks: 6.2.2 reports CVE-2025-30208 (/etc/passwd with ?raw??) and
CVE-2025-32395 (through a # in the path), 6.2.3 and 6.2.5 CVE-2025-32395,
6.2.6 nothing; CVE-2025-31125 (?import&?inline=1.wasm?init) on 6.2.2 and
6.2.3, CVE-2025-31486 (?.svg?.wasm?init) on 6.2.2 to 6.2.4. Pass yawast's
path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

A, B = "app.vite.cve-2025-30208", "app.vite.cve-2025-32395"
C, D = "app.vite.cve-2025-31125", "app.vite.cve-2025-31486"
TARGETS = [("6.2.2", "http://127.0.0.1:9161/", {A, B, C, D}), ("6.2.3", "http://127.0.0.1:9162/", {B, C, D}),
           ("6.2.4", "http://127.0.0.1:9165/", {B, D}), ("6.2.5", "http://127.0.0.1:9163/", {B}),
           ("6.2.6", "http://127.0.0.1:9164/", set())]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(120):  # each installs Vite at start
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.vite-files", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] in (A, B, C, D)})
    good = got == sorted(want)
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
