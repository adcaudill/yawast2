#!/usr/bin/env python3
"""Scans the lab's Webmin servers (at once) with apps.webmin, and
password_change.cgi's form with the generic inject.cmdi (at --level
intrusive), and checks: 1.910 reports CVE-2019-15107 both ways
(password_change.cgi's old= echoing a marker and a product; inject.cmdi
certain on old), 1.930 nothing (its version rules the probe out). Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.request

RULE = "app.webmin.cve-2019-15107"
TARGETS = [("1.910", "https://127.0.0.1:10011/", True), ("1.930", "https://127.0.0.1:10012/", False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


CTX = ssl._create_unverified_context()


def up(url):
    try:
        with urllib.request.urlopen(url, timeout=10, context=CTX) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(60):
    if all(up(u) for _, u, _ in TARGETS):
        break
    time.sleep(2)

d = tempfile.mkdtemp()
procs = []
for name, url, vulnerable in TARGETS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.webmin", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, vulnerable, p, out))
    # The form as Webmin's own page posts it, for a user that doesn't exist
    # (the backdoor's condition), with the Referer and cookies it wants.
    gout = out + ".generic.json"
    g = subprocess.Popen([yawast, "scan", url + "password_change.cgi", "--method", "POST",
                          "--data", "user=labnobody&pam=&expired=2&old=test&new1=test2&new2=test2",
                          "-H", "Referer: " + url + "session_login.cgi", "--cookie", "redirect=1; testing=1; sid=x; sessiontest=1",
                          "--level", "intrusive", "--checks", "recon.root,discovery.target,inject.cmdi",
                          "--format", "json", "--output", gout], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name + ", inject.cmdi", vulnerable, g, gout))
ok = True
for name, vulnerable, p, out in procs:
    p.wait()
    fs = json.load(open(out))["findings"]
    if out.endswith(".generic.json"):
        got = sorted({f["location"].get("parameter") for f in fs if f["rule_id"] == "inject.cmdi" and f["confidence"] == "certain"})
        good = got == (["old"] if vulnerable else [])
    else:
        got = sorted({f["rule_id"] for f in fs if f["rule_id"] == RULE})
        good = got == ([RULE] if vulnerable else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
