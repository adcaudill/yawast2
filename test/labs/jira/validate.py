#!/usr/bin/env python3
"""Starts the lab's Jira servers in two groups (all three don't fit in
Docker's default VM), sets each up with setup.py (Atlassian's timebomb
license, and the Contact Administrators form on), scans it with apps.jira,
and checks: 8.1.0 reports CVE-2026-21589 and CVE-2021-26086 (certain:
WEB-INF/web.xml served through '..::' and through /s/…/_/;/) and
CVE-2019-11581 (firm: an affected version serving the contact form);
8.5.14 CVE-2026-21589 only (its form is on too, but its version is
fixed); 10.3.26 nothing (set up without the form: Jira 10's login
refuses setup.py's post, and its version is fixed anyway). Pass yawast's path as the first argument, or have
it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]
WR, SEMI, CONTACT = "app.jira.cve-2026-21589", "app.jira.cve-2021-26086", "app.jira.cve-2019-11581"
GROUPS = [  # setup.py's options; (service, URL, database, findings)
    (["--contact-form"], [("jira-810", "http://127.0.0.1:10983", "j810", {WR: "certain", SEMI: "certain", CONTACT: "firm"}),
     ("jira-8514", "http://127.0.0.1:10984", "j8514", {WR: "certain"})]),
    # Jira 10's login refuses setup.py's form post; its version is fixed anyway.
    ([], [("jira-10326", "http://127.0.0.1:10985", "j10326", {})]),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def started(url):
    """The setup wizard, or a set-up Jira: past startup.jsp."""
    req = urllib.request.Request(url + "/")
    opener = urllib.request.build_opener(type("NoRedirect", (urllib.request.HTTPRedirectHandler,),
                                              {"redirect_request": lambda *a, **k: None}))
    try:
        r = opener.open(req, timeout=10)
        return r.status == 200
    except urllib.error.HTTPError as e:
        return e.code in (301, 302) and "startup" not in (e.headers.get("Location") or "")
    except OSError:
        return False


ok = True
d = tempfile.mkdtemp()
subprocess.run(COMPOSE + ["up", "-d", "postgres"], capture_output=True, check=True)
for opts, group in GROUPS:
    subprocess.run(COMPOSE + ["up", "-d"] + [s for s, _, _, _ in group], capture_output=True, check=True)
    for _ in range(90):  # a few minutes each
        if all(started(u) for _, u, _, _ in group):
            break
        time.sleep(10)
    subprocess.run([sys.executable, os.path.join(HERE, "setup.py")] + opts + [f"{u}={db}" for _, u, db, _ in group],
                   check=True)
    for service, url, _, want in group:
        out = os.path.join(d, service + ".json")
        subprocess.run([yawast, "scan", url + "/", "--checks", "recon.root,apps.jira", "--format", "json", "--output", out],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        got = {f["rule_id"]: f["confidence"] for f in json.load(open(out))["findings"] if f["rule_id"].startswith("app.jira.")}
        good = got == want
        ok = ok and good
        print(f"{service}: {dict(sorted(got.items())) or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
    subprocess.run(COMPOSE + ["stop"] + [s for s, _, _, _ in group], capture_output=True)
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
