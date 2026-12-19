#!/usr/bin/env python3
"""Scans the lab's MantisBT 2.15.0, signed in as administrator, from its bug
list with the generic inject.xss and checks CVE-2018-16514:
view_filters_page.php writes its PATH_INFO into its links unescaped, which
inject.xss finds through a segment added after the script. Run setup.py
first. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

WAIT = 300
WATCH = {"inject.xss.reflected"}
os.environ["YAWAST_LOGIN_PASSWORD"] = "root"
LOGIN = ["--login-user", "administrator", "--login-url", "http://127.0.0.1:8665/login_page.php"]
TARGETS = [  # name, URL, checks, scan arguments, findings expected: (rule, text in the payload or @parameter)
    # The crawl from the root doesn't reach the filters page in its budget:
    # the scan starts at the bug list, which links to it.
    ("MantisBT 2.15.0 (CVE-2018-16514)", "http://127.0.0.1:8665/view_all_bug_page.php",
     "recon.root,auth.login,discovery.crawl,inject.xss", LOGIN, [("inject.xss.reflected", "@PATH_INFO")]),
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
