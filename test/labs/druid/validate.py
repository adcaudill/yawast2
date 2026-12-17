#!/usr/bin/env python3
"""Scans the lab's two Druid servers (at once) with apps.druid and checks:
0.20.0 reports CVE-2021-25646 (certain: the sampler returned the product
yawast's JavaScript function computed); 0.20.1 reports nothing, and the
check sent its sampler nothing, ruled out by /status. Pass yawast's path as
the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request

SCANS = [("0.20.0", "http://127.0.0.1:9771/", {"app.druid.cve-2021-25646": "certain"}, True),
         ("0.20.1", "http://127.0.0.1:9772/", {}, False)]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def up(url):
    try:
        with urllib.request.urlopen(url + "status", timeout=5) as r:
            return r.status == 200
    except OSError:
        return False


for _ in range(90):  # Druid takes a minute to start
    if all(up(u) for _, u, _, _ in SCANS):
        break
    time.sleep(2)
time.sleep(10)  # the overlord's leadership, after the coordinator answers

d = tempfile.mkdtemp()
procs = []
for name, url, want, sampled in SCANS:
    out, trace = os.path.join(d, name + ".json"), os.path.join(d, name + ".trace")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.dru*", "--format", "json", "--output", out,
                          "--trace", trace], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, want, sampled, p, out, trace))
ok = True
for name, want, sampled, p, out, trace in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{name}:")
    got = {f["rule_id"]: f["confidence"] for f in rep["findings"] if f["rule_id"].startswith("app.druid")}
    for r in sorted(set(got) | set(want)):
        mark = "" if got.get(r) == want.get(r) else f"   <-- want {want.get(r, 'nothing')}"
        ok = ok and not mark
        print(f"  {r} {got.get(r, '-')}{mark}")
    posts = sum(1 for line in open(trace) if '"druid/indexer/v1/sampler"' in line or "/druid/indexer/v1/sampler" in line)
    good = (posts > 0) == sampled
    ok = ok and good
    print(f"  sampler requests: {posts}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
