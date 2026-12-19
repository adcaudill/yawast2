#!/usr/bin/env python3
"""Scans the lab's Gradio apps (at once) with apps.gradio-files and checks:
4.10.0 reports CVE-2024-1561 (component_server copying /etc/passwd into
the cache) and CVE-2023-51449 (/file= through ../ from an upload), 4.12.0
CVE-2024-1561, 4.13.0 nothing; of the upload apps, 4.19.1 reports
CVE-2024-1728 (/etc/passwd taken as an UploadButton's file), 4.19.2
nothing. Pass yawast's path as the first argument,
or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

A, B, C = "app.gradio.cve-2024-1561", "app.gradio.cve-2023-51449", "app.gradio.cve-2024-1728"
TARGETS = [("4.10.0", "http://127.0.0.1:9411/", {A, B}), ("4.12.0", "http://127.0.0.1:9412/", {A}), ("4.13.0", "http://127.0.0.1:9413/", set()),
           ("4.19.1 (upload)", "http://127.0.0.1:9414/", {C}), ("4.19.2 (upload)", "http://127.0.0.1:9415/", set())]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "config", timeout=10) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(90):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, want in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.gradio-files", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] in (A, B, C)})
    good = got == sorted(want)
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
