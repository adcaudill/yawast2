#!/usr/bin/env python3
"""Scans both releases with yawast and compares the findings. YAWAST names the
program to use (else it's built from this repository)."""
import json, os, pathlib, subprocess, tempfile, time, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[3]
RULES = {"app.vigorconnect.cve-2021-20123", "app.vigorconnect.cve-2021-20124"}
bad = 0
with tempfile.TemporaryDirectory() as tmp:
    yawast = os.environ.get("YAWAST")
    if not yawast:
        yawast = tmp + "/yawast"
        subprocess.run(["go", "build", "-o", yawast, "./cmd/yawast"], cwd=ROOT, check=True)
    for name, port, want in (("1.5.2", 11072, RULES), ("1.6.1", 11073, set())):
        url = f"http://127.0.0.1:{port}/"
        for _ in range(60):
            try:
                urllib.request.urlopen(url, timeout=3).read()
                break
            except OSError:
                time.sleep(1)
        else:
            raise SystemExit(f"{name} doesn't answer")
        out = tmp + "/out.json"
        subprocess.run([yawast, "scan", url, "--checks", "recon.root,apps.vigorconnect", "--level", "safe", "--format", "json",
                        "--output", out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(out) as f:
            got = {x["rule_id"] for x in json.load(f)["findings"]} & RULES
        bad += got != want
        print(f"{name}: {', '.join(sorted(got)) or 'nothing'}" + ("" if got == want else "   <-- UNEXPECTED"))
raise SystemExit(1 if bad else 0)
