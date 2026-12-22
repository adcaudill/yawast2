#!/usr/bin/env python3
"""Scans each emulated device with yawast, and compares the known exploited
vulnerabilities it reports with those the firmware has. One device runs at a
time: each is started, scanned, and removed, unless it was running already.

validate.py [service or part of one ...]; YAWAST names the program to use
(else it's built from this repository)."""
import http.client, json, os, pathlib, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COMPOSE = ["docker", "compose", "-f", str(HERE / "compose.yaml")]
CHECKS = "recon.root,discovery.crawl,apps.dlink-router,apps.dlink-nas,apps.netgear,apps.draytek,apps.tenda,apps.trendnet,apps.tplink,apps.asus"

# service, port, the rules expected, checks besides the above
DEVICES = [
    ("dir645-104", 11050, {"app.dlink.cve-2015-2051", "app.dlink.cve-2021-40655", "app.dlink.cve-2024-0769"}, ""),
    ("dir645-105", 11051, {"app.dlink.cve-2021-40655", "app.dlink.cve-2024-0769"}, ""),
    ("dir868l", 11052, {"app.dlink.cve-2021-40655", "app.dlink.cve-2024-0769"}, ""),
    ("dir868l", 11053, {"app.dlink.cve-2018-6530", "app.dlink.cve-2019-17621"}, ""),  # the UPnP port
    ("dir866l", 11062, {"app.dlink.cve-2019-16920"}, ""),
    ("dns320-200", 11063, {"app.dlink.cve-2020-25506"}, ""),
    ("dns320", 11056, {"inject.cmdi"}, ",inject.cmdi"),  # CVE-2019-16057, by the general check
    ("dns320l", 11058, {"app.dlink.cve-2024-3272", "app.dlink.cve-2024-3273"}, ""),
    ("wnap320-203", 11054, {"app.netgear.cve-2016-1555"}, ""),
    ("wnap320-305", 11055, set(), ""),
    ("r7000", 11057, {"app.netgear.cve-2016-6277"}, ""),
    ("r8500", 11066, {"app.netgear.cve-2016-6277", "app.netgear.cve-2017-5521"}, ""),
    ("r8500-fixed", 11067, set(), ""),
    ("tew731br", 11064, {"app.trendnet.cve-2015-1187"}, ""),
    ("tew731br-202", 11065, {"app.trendnet.cve-2015-1187"}, ""),
    ("vigor2960-144", 11059, {"app.draytek.cve-2020-8515", "app.draytek.cve-2020-15415"}, ""),
    ("vigor2960-151", 11060, {"app.draytek.cve-2020-15415"}, ""),
    ("ac15", 11061, {"app.tenda.cve-2020-10987"}, ""),
    ("ax21", 11080, {"app.tplink.cve-2023-1389"}, ""),
    ("ax21-fixed", 11083, set(), ""),
    ("wr841n-150104", 11081, {"http.static-traversal"}, ",http.static-traversal"),  # CVE-2015-3035, by the general check
    ("wr841n-150310", 11082, set(), ",http.static-traversal"),
    ("gt-ac2900", 11084, {"app.asus.cve-2021-32030"}, ""),
    ("gt-ac2900-fixed", 11085, set(), ""),
    ("dgn2200", 11086, {"app.netgear.cve-2017-6077", "app.netgear.cve-2017-6334"}, ""),
]
# Vulnerabilities behind a sign-in: the default account's.
SIGN_IN = {"dgn2200": ["--header", "Authorization: Basic YWRtaW46cGFzc3dvcmQ="]}


def ready(port):
    """Up, and still up: a NAS restarts its web server as it boots."""
    good, end = 0, time.time() + 120
    while time.time() < end and good < 4:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            c.request("GET", "/")
            c.getresponse()
            good += 1
        except (OSError, http.client.HTTPException):
            good = 0
        c.close()
        time.sleep(1)
    return good == 4


def scan(yawast, service, port, extra, out):
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{port}/", "--checks", CHECKS + extra, "--level", "intrusive",
                    "--max-time", "100s", "--format", "json", "--output", out, *SIGN_IN.get(service, [])], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with open(out) as f:
        found = {x["rule_id"] for x in json.load(f)["findings"]}
    return {r for r in found if r.startswith(("app.dlink.", "app.netgear.", "app.draytek.", "app.tenda.", "app.trendnet.", "app.tplink.", "app.asus.",
                                                 "inject.cmdi", "http.static-traversal"))}


def main():
    only = sys.argv[1:]
    chosen = [d for d in DEVICES if not only or any(o in d[0] for o in only)]
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        yawast = os.environ.get("YAWAST")
        if not yawast:
            yawast = tmp + "/yawast"
            subprocess.run(["go", "build", "-o", yawast, "./cmd/yawast"], cwd=ROOT, check=True)
        up = set(subprocess.run(COMPOSE + ["ps", "--services"], capture_output=True, text=True).stdout.split())
        for i, (service, port, want, extra) in enumerate(chosen):
            if service not in up and (i == 0 or chosen[i - 1][0] != service):
                subprocess.run(COMPOSE + ["up", "-d", "--build", service], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            # The UPnP port doesn't answer a plain request: its device's web port does.
            first = next(p for s, p, _, _ in DEVICES if s == service)
            got = scan(yawast, service, port, extra, tmp + "/out.json") if ready(first) else {"no answer"}
            bad += got != want
            print(f"{service} ({port}): {', '.join(sorted(got)) or 'nothing'}" + ("" if got == want else f"   <-- UNEXPECTED, not {sorted(want)}"), flush=True)
            if service not in up and (i + 1 == len(chosen) or chosen[i + 1][0] != service):
                subprocess.run(COMPOSE + ["rm", "-sf", service], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return 1 if bad or not chosen else 0


raise SystemExit(main())
