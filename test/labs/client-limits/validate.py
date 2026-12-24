#!/usr/bin/env python3
"""Scans the lab's four sites and compares the findings of
logic.client-limits with those expected: every limit reported where the
server lacks it, and none where it has it. Pass yawast's path as the first
argument, or have it on PATH; needs Chrome or Chromium."""
import json, re, shutil, subprocess, sys, tempfile, urllib.request
from concurrent.futures import ThreadPoolExecutor

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
CHECKS = "recon.root,discovery.crawl,discovery.render,discovery.files,discovery.openapi,discovery.form-limits,logic.client-limits"
WANT = {9621: """choice /api/rooms|choice /events|negative /api/ratings|negative /api/rooms|negative /bookings|negative /cart/add|price /cart/add
range /api/ratings|range /api/rooms|range /bookings|range /cart/add|range /events|range /profile/edit|read-only /profile/edit
text /api/rooms|text /bookings|text /events|text /profile/edit""", 9622: "", 9623: "negative /Orders/Create|range /Orders/Create|text /Orders/Create", 9624: ""}
d = tempfile.mkdtemp()


def scan(port):
    out = f"{d}/{port}.json"
    p = subprocess.run([yawast, "scan", f"http://127.0.0.1:{port}/", "--level", "intrusive", "--checks", CHECKS, "--format", "json", "-o", out, "--debug"],
                       capture_output=True, text=True, timeout=600)
    open(f"{d}/{port}.log", "w").write(p.stderr)
    rep = json.load(open(out))
    return port, {f["rule_id"].replace("logic.client-only.", "") + " " + re.sub(r"^http://[^/]+", "", f["location"]["url"])
                  for f in rep["findings"] if f["rule_id"].startswith("logic.")}


ok = True
with ThreadPoolExecutor(2) as ex:
    for port, got in ex.map(scan, WANT):
        want = {w for w in re.split(r"[|\n]", WANT[port]) if w}
        good = got == want
        ok &= good
        print(f"{port}: {len(got)} of {len(want)} expected" + ("" if good else f"\n  missing: {sorted(want - got)}\n  unexpected: {sorted(got - want)}"))
for port in (9621, 9622):
    p = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/profile.json"))
    if p != {"nickname": "Lab", "age": "30", "plan": "Free"}:
        ok = False
        print(f"{port}: the profile wasn't put back: {p}")
print("logs:", d)
raise SystemExit(0 if ok else 1)
