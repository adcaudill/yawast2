#!/usr/bin/env python3
"""Scans each service in the lab with http.websocket and compares, for each
WebSocket, what yawast reported (a finding's rule and the origin accepted,
or the observation's verdict) with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]
"""
import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = {"node-ws": 8531, "socketio": 8532, "django": 8533, "gorilla": 8534, "spring": 8535,
            "signalr": 8536, "signalr-safe": 8537, "actioncable": 8538, "actioncable-safe": 8539}


def ready(port):
    for _ in range(90):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5):  # noqa: S310 - the lab
                return True
        except urllib.error.HTTPError:
            return True
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(2)
    return False


def scan(yawast, name, out_dir):
    out = os.path.join(out_dir, name + ".json")
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{SERVICES[name]}/", "--checks",
                    "recon.root,discovery.crawl,http.websocket", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = {}
    for o in report.get("observations", []):
        if o["kind"] == "websocket":
            u = urllib.parse.urlsplit(o["subject"])
            got[u.path + ("?" + u.query if u.query else "")] = o["value"]
    for f in report.get("findings", []):
        if f["rule_id"].startswith("http.websocket."):
            u = urllib.parse.urlsplit(f["location"]["url"])
            d = f["evidence"].get("data", {})
            got[u.path + ("?" + u.query if u.query else "")] = (
                f'{f["rule_id"]} ({d.get("accepted")}; {d.get("framework")}; cookies: {d.get("cookies")})')
    return name, dict(sorted(got.items()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for s, port in SERVICES.items():
        if not ready(port):
            sys.exit(f"{s} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="websocket-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        got = dict(pool.map(lambda s: scan(args.yawast, s, out_dir), SERVICES))
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for s in SERVICES:
        print(s)
        want = expected.get(s)
        for ws, verdict in got[s].items():
            mark = ""
            if want is not None and want.get(ws) != verdict:
                mark = f"  ⚠ expected {want.get(ws)}"
                mismatches.append(f"{s} {ws}: got {verdict}, expected {want.get(ws)}")
            print(f"  {ws:45} {verdict}{mark}")
        for ws in (want or {}):
            if ws not in got[s]:
                mismatches.append(f"{s} {ws}: not reported, expected {want[ws]}")
                print(f"  {ws:45} -  ⚠ expected {want[ws]}")
    print(f"\nreports in {out_dir}")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(got, f, indent=1)
            f.write("\n")
        print(f"wrote {path}")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
