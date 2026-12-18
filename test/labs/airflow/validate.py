#!/usr/bin/env python3
"""Scans the lab's two Airflow servers (at once) with apps.airflow, at
--level safe and --level dangerous, and checks: 1.10.10 reports the open
experimental API (certain) and the example DAG's command injection (firm
at safe; certain at dangerous, from a run that printed the shell's
product); 1.10.11 reports nothing, ruled out by its version; and the
dangerous scan left the example DAG paused, as it found it. Then, with
http.flask-session: 1.10.10 and 1.10.11 report CVE-2020-17526 (sessions
signed with the default temporary_key), 1.10.15 nothing (its key is
generated). Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

V10, V11, V15 = "http://127.0.0.1:9761/", "http://127.0.0.1:9762/", "http://127.0.0.1:9764/"
SECRET = "app.airflow.cve-2020-17526"
SESSIONS = [("1.10.10", V10, True), ("1.10.11", V11, True), ("1.10.15", V15, False)]
API, DAG = "api/experimental/", "api/experimental/dags/example_trigger_target_dag/"
SCANS = [  # name, URL, level, expected {rule: confidence}
    ("1.10.10, safe", V10, "safe", {"app.airflow.cve-2020-13927": "certain", "app.airflow.cve-2020-11978": "firm"}),
    ("1.10.10, dangerous", V10, "dangerous", {"app.airflow.cve-2020-13927": "certain", "app.airflow.cve-2020-11978": "certain"}),
    ("1.10.11, safe", V11, "safe", {}),
    ("1.10.11, dangerous", V11, "dangerous", {}),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ""
    except OSError:
        return 0, ""


# Airflow takes a minute to start, and its scheduler longer to load the
# example DAGs.
for _ in range(90):
    if get(V10 + DAG + "tasks/bash_task")[0] == 200 and get(V11 + "admin/")[0] == 200 and get(V15 + "admin/")[0] == 200:
        break
    time.sleep(2)
time.sleep(5)

d = tempfile.mkdtemp()
procs = []
for name, url, level, want in SCANS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    # The crawl finds the UI's version, as a scan would; apps.* selects the
    # check without naming it, so the version can rule it out.
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,discovery.crawl,apps.air*", "--level", level,
                          "--format", "json", "--output", out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{name}:")
    got = {f["rule_id"]: f["confidence"] for f in rep["findings"] if f["rule_id"].startswith("app.airflow")}
    for r in sorted(set(got) | set(want)):
        mark = "" if got.get(r) == want.get(r) else f"   <-- want {want.get(r, 'nothing')}"
        ok = ok and not mark
        print(f"  {r} {got.get(r, '-')}{mark}")
    for c in rep["checks"]:
        if c["id"] == "apps.airflow":
            print(f"  apps.airflow: {c['status']} {c.get('reason', '')}")
            if "1.10.11" in name and "not applicable" not in c.get("reason", ""):
                print("    <-- want it ruled out by the version")
                ok = False
status, body = get(V10 + DAG + "paused")
good = status == 200 and json.loads(body).get("is_paused") is True
ok = ok and good
print(f"example DAG paused after the scans: {good}{'' if good else '   <-- UNEXPECTED: ' + body}")
for name, url, vulnerable in SESSIONS:
    out = os.path.join(d, "session.json")
    subprocess.run([yawast, "scan", url, "--checks", "recon.root,http.flask-session", "--format", "json", "--output", out],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got = sorted({f["rule_id"] for f in json.load(open(out))["findings"] if f["rule_id"] == SECRET})
    good = got == ([SECRET] if vulnerable else [])
    ok = ok and good
    print(f"{name}, session key: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
