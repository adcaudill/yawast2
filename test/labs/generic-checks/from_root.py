#!/usr/bin/env python3
"""Validates that the generic checks find these labs' CVEs from the site's
root, with no start URL and no request given (--data): the crawl and
discovery.product-endpoints (internal/endpoints' catalog) must reach the
input. It scans each target below whose lab is up (start the labs first;
those not up are skipped and listed) and checks the finding's rule and
parameter, or that nothing is reported. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, urllib.error, urllib.request

DISCOVERY = "recon.root,discovery.crawl,discovery.product-endpoints,"
INTRUSIVE = ["--level", "intrusive"]


def oob(port):
    return ["--oob", f"http://127.0.0.1:{port}", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "15s"]


# lab, name, root URL, the generic check, extra arguments, (rule, parameter) expected or None.
TARGETS = [
    ("zabbix-sqli", "Zabbix 3.0.3 (CVE-2016-10134)", "http://127.0.0.1:10241/", "inject.sqli", [], ("inject.sqli", "profileIdx2")),
    ("zabbix-sqli", "Zabbix 3.0.4", "http://127.0.0.1:10242/", "inject.sqli", [], None),
    ("cacti-sqli", "Cacti 1.2.24 (CVE-2023-39361)", "http://127.0.0.1:10251/", "inject.sqli", [], ("inject.sqli", "rfilter")),
    ("cacti-sqli", "Cacti 1.2.25", "http://127.0.0.1:10252/", "inject.sqli", [], None),
    ("phpmyadmin-lfi", "phpMyAdmin 4.8.1 (CVE-2018-12613)", "http://127.0.0.1:10281/", "inject.path-traversal", [],
     ("inject.path-traversal", "target")),
    ("phpmyadmin-lfi", "phpMyAdmin 4.8.2", "http://127.0.0.1:10282/", "inject.path-traversal", [], None),
    ("joomla-fields", "Joomla 3.7.0 (CVE-2017-8917)", "http://127.0.0.1:10021/", "inject.sqli", [],
     ("inject.sqli", "list[fullordering]")),
    ("joomla-fields", "Joomla 3.7.1", "http://127.0.0.1:10022/", "inject.sqli", [], None),
    ("webmin", "Webmin 1.910 (CVE-2019-15107)", "https://127.0.0.1:10011/", "inject.cmdi", INTRUSIVE, ("inject.cmdi", "old")),
    ("webmin", "Webmin 1.930", "https://127.0.0.1:10012/", "inject.cmdi", INTRUSIVE, None),
    ("metabase-geojson", "Metabase 0.40.4 (CVE-2021-41277)", "http://127.0.0.1:9271/", "inject.path-traversal", [],
     ("inject.path-traversal", "url")),
    ("metabase-geojson", "Metabase 0.40.5", "http://127.0.0.1:9272/", "inject.path-traversal", [], None),
    ("spark", "Spark 3.2.1, ACLs on (CVE-2022-33891)", "http://127.0.0.1:9801/", "inject.cmdi", INTRUSIVE, ("inject.cmdi", "doAs")),
    ("spark", "Spark 3.2.2, ACLs on", "http://127.0.0.1:9803/", "inject.cmdi", INTRUSIVE, None),
    ("wordpress-kubio", "Kubio 2.5.1 (CVE-2025-2294)", "http://127.0.0.1:10201/", "inject.path-traversal", [],
     ("inject.path-traversal", "__kubio-site-edit-iframe-classic-template")),
    ("wordpress-kubio", "Kubio 2.5.2", "http://127.0.0.1:10202/", "inject.path-traversal", [], None),
    ("weblogic", "WebLogic 10.3.6, UDDI (CVE-2014-4210)", "http://127.0.0.1:9421/", "inject.ssrf", oob(9420), ("inject.ssrf", "operator")),
    ("weblogic", "WebLogic 10.3.6, wls-wsat (CVE-2017-10271)", "http://127.0.0.1:9421/", "inject.deserialization",
     INTRUSIVE + oob(9420), ("inject.deserialization", None)),
    ("weblogic", "WebLogic 12.2.1.3", "http://127.0.0.1:9422/", "inject.deserialization", INTRUSIVE + oob(9420), None),
    ("ofbiz", "OFBiz 17.12.01 (CVE-2020-9496)", "https://127.0.0.1:9791/", "inject.deserialization", INTRUSIVE + oob(9790),
     ("inject.deserialization", "serializable")),
    ("ofbiz", "OFBiz 18.12.14", "https://127.0.0.1:9794/", "inject.deserialization", INTRUSIVE + oob(9790), None),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl._create_unverified_context()
insecure.set_ciphers("DEFAULT:@SECLEVEL=0")  # old labs' TLS (Webmin 1.910)


def up(url):
    try:
        urllib.request.urlopen(url, timeout=10, context=insecure)
    except urllib.error.HTTPError:
        return True
    except OSError:
        return False
    return True


d = tempfile.mkdtemp()
procs, skipped = [], set()
for lab, name, url, check, extra, want in TARGETS:
    if not up(url):
        skipped.add(lab)
        continue
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    args = [yawast, "scan", url] + extra + ["--checks", DISCOVERY + check, "--format", "json", "--output", out]
    procs.append((name, check, want, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = bool(procs)
for name, check, want, p, out in procs:
    p.wait()
    fs = [f for f in json.load(open(out))["findings"] if f["rule_id"].startswith("inject.") and f["rule_id"] != "inject.deserialization.input"]
    got = sorted({(f["rule_id"], f["location"].get("parameter")) for f in fs})
    good = (want in got) if want else not got
    ok = ok and good
    print(f"{name}: {got or 'nothing'}" + ("" if good else f"   <-- want {want or 'nothing'}"))
if skipped:
    print("not up (skipped):", ", ".join(sorted(skipped)))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
