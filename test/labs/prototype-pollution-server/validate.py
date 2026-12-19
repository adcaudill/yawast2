#!/usr/bin/env python3
"""Scans the lab's sites at --level dangerous (at once) and checks
inject.prototype-pollution.server: found on the vulnerable ones (by the
cors middleware's exposedHeaders on Express 4.21, by "json spaces" on
Express 4.17): lodash's merge (CVE-2018-3721), deep-extend (CVE-2018-3750),
hoek (CVE-2018-3728), merge (CVE-2018-16469), extend (CVE-2018-16492),
merge-deep (CVE-2018-3722), assign-deep (CVE-2018-3720), just-extend
(CVE-2018-16489), node.extend (CVE-2018-16491), defaults-deep
(CVE-2018-3723), merge-options (CVE-2018-3752), lodash.merge and
lodash.mergewith (CVE-2018-16487), lodash.defaultsdeep (CVE-2019-10744),
deap (CVE-2018-3749), extend2 (CVE-2021-23568), deeply (CVE-2019-10750) and
nested-object-assign (CVE-2021-23329); not on their fixed
releases; and each put back after (no header named, JSON compact), except
merge-deep, defaults-deep and lodash.defaultsdeep, which can't be undone (null skipped, or only
missing values set): the scan says so, and the site stays polluted until
it restarts. Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, urllib.request

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()
E = "Access-Control-Expose-Headers"
want = {9651: E, 9652: None, 9653: "indented by seven spaces",
        9654: E, 9655: None,  # deep-extend 0.5.0, 0.5.1
        9656: E, 9657: None,  # hoek 4.2.0, 4.2.1
        9660: E, 9661: None,  # merge 1.2.0, 1.2.1
        9662: E, 9663: None,  # extend 3.0.1, 3.0.2
        9664: E, 9665: None,  # merge-deep 3.0.0, 3.0.1
        9666: E, 9667: None,  # assign-deep 0.4.6, 0.4.7
        9668: E, 9669: None,  # just-extend 3.0.0, 4.0.2
        9670: E, 9671: None,  # node.extend 2.0.0, 2.0.1
        9672: E, 9673: None,  # defaults-deep 0.2.3, 0.2.4
        9674: E, 9675: None,  # merge-options 1.0.0, 1.0.1
        9676: E, 9677: None,  # lodash.merge 4.6.0, 4.6.2
        9678: E, 9679: None,  # lodash.mergewith 4.6.0, 4.6.2
        9680: E, 9681: None,  # lodash.defaultsdeep 4.6.0, 4.6.1
        9682: E, 9683: None,  # deap 1.0.0, 1.0.1
        9684: E, 9685: None,  # extend2 1.0.0, 1.0.1
        9686: E, 9687: None,  # deeply 2.0.3, 3.1.0
        9688: E, 9689: None}  # nested-object-assign 1.0.3, 1.0.4
STAYS = {9664, 9672, 9680}  # merge-deep skips null, defaults-deep sets only what's missing: neither can be undone
procs = {p: subprocess.Popen([yawast, "scan", f"http://127.0.0.1:{p}/", "--level", "dangerous", "--format", "json",
                              "--output", os.path.join(d, f"{p}.json")],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for p in want}
ok = True
for p, how in want.items():
    procs[p].wait()
    rep = json.load(open(os.path.join(d, f"{p}.json")))
    fs = [f for f in rep["findings"] if f["rule_id"] == "inject.prototype-pollution.server"]
    got = fs[0]["evidence"]["data"]["how"] if fs else None
    good = (how is None and not fs) or (how is not None and len(fs) == 1 and how in got)
    req = urllib.request.Request(f"http://127.0.0.1:{p}/api/status", headers={"Origin": "https://x.test"})
    with urllib.request.urlopen(req) as r:
        body, exposed = r.read().decode(), r.headers.get("Access-Control-Expose-Headers")
    put_back = "\n" not in body and not exposed
    if p in STAYS:
        noted = any("restart the application" in n for c in rep["checks"] for n in (c.get("notes") or []))
        put_back = not put_back and noted  # still polluted, and the scan said so
    ok = ok and good and put_back
    print(f"{p}: {'found' if fs else 'nothing'}{'' if good else '   <-- UNEXPECTED'}; "
          f"after: {('still polluted, as the scan noted' if p in STAYS else 'as before') if put_back else 'UNEXPECTED STATE'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
