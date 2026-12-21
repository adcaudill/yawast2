#!/usr/bin/env python3
"""Scans the lab's two ActiveMQ consoles (at once) with
apps.activemq-jolokia at dangerous, with --oob (the lab's
interactsh-server), and checks: 6.2.2 reports CVE-2026-34197 (a
connector added through Jolokia, removed at once, and its URL fetched),
6.2.3 nothing. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 180
WATCH = {"app.activemq.cve-2026-34197"}
CHECKS = "recon.root,apps.activemq-jolokia"
ARGS = ["--level", "dangerous"] + ["--oob", "http://127.0.0.1:10899", "--oob-domain", "oast.example.com", "--oob-token", "lab-only-oob-token", "--oob-wait", "15s"]
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("ActiveMQ 6.2.2 (CVE-2026-34197)", "http://127.0.0.1:10900/", CHECKS, ARGS, [("app.activemq.cve-2026-34197", "addNetworkConnector")]),
    ("ActiveMQ 6.2.3", "http://127.0.0.1:10901/", CHECKS, ARGS, []),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl.create_default_context()
insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10, context=insecure):
            return True
    except urllib.error.HTTPError:
        return True  # answering, whatever the status
    except OSError:
        return False


for _ in range(WAIT // 5):
    if all(up(t[1]) for t in TARGETS):
        break
    time.sleep(5)

d = tempfile.mkdtemp()
procs = []
for name, url, checks, args, want in TARGETS:
    if not up(url):
        print(f"{name}: not up, skipped")
        continue
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", checks, *args, "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, p, out))
ok = True
for name, want, p, out in procs:
    p.wait()
    found = [(f["rule_id"], ((f.get("evidence") or {}).get("payload") or "") + " @" + (f["location"].get("parameter") or ""))
             for f in json.load(open(out))["findings"]
             if f["rule_id"] in WATCH]
    good = all(any(r == rule and (sub is None or sub in pl) for r, pl in found) for rule, sub in want) and \
        all(any(r == rule and (sub is None or sub in pl) for rule, sub in want) for r, pl in found)
    ok = ok and good
    shown = sorted({f"{r} ({pl[:40]})" for r, pl in found})
    print(f"{name}: {shown or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
