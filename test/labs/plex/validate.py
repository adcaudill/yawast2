#!/usr/bin/env python3
"""Scans the lab's Plex servers with apps.plex, with and without --oob
(the lab's interactsh-server), and checks: 1.43.2 reports CVE-2026-96652
(firm: the timeline took a URL as its protocol; certain with --oob, from
the server's request to it) and CVE-2026-96654, CVE-2026-96655 and
CVE-2026-96656 (firm, from /identity's version); 1.43.3.10861 nothing.
Plex posts to the URL when it drops the client, 30 seconds on, so the
--oob scans wait 45 seconds. Pass yawast's path as the first argument, or
have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

SSRF = "app.plex.cve-2026-96652"
VER = {"app.plex.cve-2026-96654": "firm", "app.plex.cve-2026-96655": "firm", "app.plex.cve-2026-96656": "firm"}
OOB = ["--oob", "http://127.0.0.1:10965", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "45s"]
TARGETS = [  # name, URL, findings without --oob, with it
    ("1.43.2", "http://127.0.0.1:10966/", {SSRF: "firm", **VER}, {SSRF: "certain", **VER}),
    ("1.43.3.10861", "http://127.0.0.1:10967/", {}, {}),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def ready(url):
    try:
        with urllib.request.urlopen(url + "identity", timeout=10) as r:
            return r.status == 200 and b"startState" not in r.read()  # plugins started
    except OSError:
        return False


for _ in range(60):
    if all(ready(u) for _, u, _, _ in TARGETS):
        break
    time.sleep(5)

d = tempfile.mkdtemp()
procs = []
for name, url, plain, with_oob in TARGETS:
    for label, extra, want in (("no --oob", [], plain), ("--oob", OOB, with_oob)):
        out = os.path.join(d, f"{name}-{label}.json".replace(" ", "_"))
        p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.plex", "--format", "json", "--output", out] + extra,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append((f"{name}, {label}", want, p, out))
ok = True
for label, want, p, out in procs:
    p.wait()
    got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.plex.")}
    good = got == want
    ok = ok and good
    print(f"{label}:" + ("".join(f"\n  {r} {c}" for r, c in sorted(got.items())) or " nothing") + ("" if good else "   <-- UNEXPECTED"))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
