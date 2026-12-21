#!/usr/bin/env python3
"""Starts the lab's Confluence servers in three groups (more than two don't
fit in Docker's default VM), sets each up (setup.py, with Atlassian's timebomb
license), scans it with apps.confluence, and checks: 8.5.0 reports
CVE-2023-22527 (certain: text-inline.vm's OGNL set a header to a chosen
product), CVE-2023-22515 and CVE-2023-22518 (firm, from the version);
8.5.3 CVE-2023-22527; 8.5.4 neither; and CVE-2026-21589 (certain:
WEB-INF/web.xml through a web resource's '..::' path) on 8.5.3 and 8.5.4,
not on 9.2.26 (nor on 8.5.0, which refuses the path; see README.md).
And 7.4.9 reports CVE-2021-26085 (certain: web.xml through /s/…/_/;/),
CVE-2026-21589, and from its version CVE-2022-26134, CVE-2021-26084 and
CVE-2023-22518; 7.4.18 CVE-2026-21589 and CVE-2023-22518 only. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]
T, S, R = "app.confluence.cve-2023-22527", "app.confluence.cve-2023-22515", "app.confluence.cve-2023-22518"
W = "app.confluence.cve-2026-21589"
F, O, K = "app.confluence.cve-2021-26085", "app.confluence.cve-2022-26134", "app.confluence.cve-2021-26084"
GROUPS = [  # (service, URL, database, findings)
    [("confluence-850", "http://127.0.0.1:10980", "c850", {T: "certain", S: "firm", R: "firm"}),  # 8.5.0 refuses CVE-2026-21589's path: see README.md
     ("confluence-853", "http://127.0.0.1:10981", "c853", {T: "certain", W: "certain"})],
    [("confluence-854", "http://127.0.0.1:10982", "c854", {W: "certain"}),
     ("confluence-9226", "http://127.0.0.1:10992", "c9226", {})],
    [("confluence-749", "http://127.0.0.1:10994", "c749", {F: "certain", W: "certain", O: "firm", K: "firm", R: "firm"}),
     ("confluence-7418", "http://127.0.0.1:10995", "c7418", {W: "certain", R: "firm"})],
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def answers(url):
    try:
        with urllib.request.urlopen(url + "/status", timeout=10) as r:
            body = r.read()
            return b"RUNNING" in body or b"FIRST_RUN" in body
    except urllib.error.HTTPError:
        return True  # it answers
    except OSError:
        return False


ok = True
d = tempfile.mkdtemp()
subprocess.run(COMPOSE + ["up", "-d", "postgres"], capture_output=True, check=True)
for group in GROUPS:
    subprocess.run(COMPOSE + ["up", "-d"] + [s for s, _, _, _ in group], capture_output=True, check=True)
    for _ in range(90):  # a few minutes each
        if all(answers(u) for _, u, _, _ in group):
            break
        time.sleep(10)
    time.sleep(10)
    subprocess.run([sys.executable, os.path.join(HERE, "setup.py")] + [f"{u}={db}" for _, u, db, _ in group],
                   stdout=subprocess.DEVNULL, check=True)
    for service, url, _, want in group:
        out = os.path.join(d, service + ".json")
        subprocess.run([yawast, "scan", url + "/", "--checks", "recon.root,apps.confluence", "--format", "json", "--output", out],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.confluence.")}
        good = got == want
        ok = ok and good
        print(f"{service}: {dict(sorted(got.items())) or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
    subprocess.run(COMPOSE + ["stop"] + [s for s, _, _, _ in group], capture_output=True)
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
