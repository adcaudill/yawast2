#!/usr/bin/env python3
"""Scans the lab's SkyWalking UIs from their roots with http.graphql (its
schema's query fields, input objects' fields among them, become points)
and the generic inject.sqli, and checks: 6.5.0 and 7.0.0 report
CVE-2020-13921 (searchEndpoint's keyword) and queryLogs' metricName, 8.3.0
metricName only (vulhub's 8.3.0-sqli, no CVE), 8.4.0 nothing. Eight JVMs
don't fit in Docker's default memory: start two pairs at a time; servers
not up are skipped. Pass yawast's path as the first argument, or have it
on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 300
WATCH = {"inject.sqli", "app.skywalking.cve-2020-9483"}
CHECKS = "recon.root,discovery.crawl,http.graphql,inject.sqli,apps.skywalking-sqli"
IDS = ("app.skywalking.cve-2020-9483", "@getLinearIntValues.metric.id")
KEYWORD, METRIC = ("inject.sqli", "@searchEndpoint.keyword"), ("inject.sqli", "@queryLogs.condition.metricName")
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("SkyWalking 6.5.0 (CVE-2020-13921, CVE-2020-9483)", "http://127.0.0.1:10414/", CHECKS, [], [KEYWORD, METRIC, IDS]),
    ("SkyWalking 7.0.0 (CVE-2020-13921, CVE-2020-9483)", "http://127.0.0.1:10413/", CHECKS, [], [KEYWORD, METRIC, IDS]),
    ("SkyWalking 8.3.0", "http://127.0.0.1:10411/", CHECKS, [], [METRIC]),
    ("SkyWalking 8.4.0", "http://127.0.0.1:10412/", CHECKS, [], []),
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
