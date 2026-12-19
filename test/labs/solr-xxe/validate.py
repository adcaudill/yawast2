#!/usr/bin/env python3
"""Scans the lab's Solrs' XML query parser (at once) with the generic
inject.xxe and checks: 7.0.1 reports CVE-2017-12629 (q's document gets an
external entity, and the parser's error names the missing file), 7.1.0
nothing. The scan starts at the demo core's select with defType=xmlparser,
which nothing links to. Pass yawast's path as the first argument, or have
it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 300
WATCH = {"inject.xxe"}
Q = "solr/demo/select?defType=xmlparser&q=%3CTermQuery%20fieldName%3D%22id%22%3E1%3C%2FTermQuery%3E"
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    ("Solr 7.0.1 (CVE-2017-12629)", "http://127.0.0.1:10381/" + Q, "recon.root,inject.xxe", [], [("inject.xxe", "@q")]),
    ("Solr 7.1.0", "http://127.0.0.1:10382/" + Q, "recon.root,inject.xxe", [], []),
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
