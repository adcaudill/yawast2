#!/usr/bin/env python3
"""Scores yawast on OWASP Benchmark for Java 1.2: for each category a
scanner can see from outside, how many of its real flaws were found and how
many of its look-alikes were reported. The crawl finds the test cases
itself, from the category's index page; no API description is given.

Usage: score.py YAWAST [--only cmdi,xss] [--out DIR] [--jobs 3] [-- more scan flags]

--list prints each missed flaw and each look-alike reported. Reports are
kept in --out. Categories about the server's own code (crypto, hash,
weakrand, trustbound) leave nothing in a response, and aren't scored;
nor is securecookie, whose cases all set one cookie, reported once."""
import argparse, collections, concurrent.futures, json, os, re, subprocess, sys, tempfile, time

BASE = "https://127.0.0.1:10951/benchmark/"
CRAWL = "discovery.crawl,discovery.render,discovery.scripted-forms,discovery.inputs,"
# category: checks to run, the rules that count, scan level
CATS = {
    "cmdi": ("inject.cmdi", r"inject\.cmdi", "intrusive"),
    "ldapi": ("inject.ldap", r"inject\.ldap", "intrusive"),
    "pathtraver": ("inject.path-traversal", r"inject\.path-traversal", "intrusive"),
    "sqli": ("inject.sqli", r"inject\.sqli", "intrusive"),
    "xpathi": ("inject.xml", r"inject\.(xpath|xml)", "intrusive"),
    "xss": ("inject.xss*", r"inject\.xss", "intrusive"),
}

ap = argparse.ArgumentParser()
ap.add_argument("yawast")
ap.add_argument("--only", default=",".join(CATS))
ap.add_argument("--out", default=None)
ap.add_argument("--jobs", type=int, default=3)
ap.add_argument("--list", action="store_true")
ap.add_argument("--report-only", action="store_true", help="score the reports already in --out")
args, more = ap.parse_known_args()
more = [m for m in more if m != "--"]
out = args.out or tempfile.mkdtemp(prefix="benchmark-")
os.makedirs(out, exist_ok=True)

truth = collections.defaultdict(dict)
for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "expected.csv")):
    if l.startswith("BenchmarkTest"):
        name, cat, real, _ = l.strip().split(",")[:4]
        truth[cat][name] = real == "true"


def scan(cat):
    checks, _, level = CATS[cat]
    f = os.path.join(out, cat)
    t = time.time()
    if not args.report_only:
        subprocess.run([args.yawast, "scan", BASE + cat + "-Index.html", "--checks", CRAWL + checks, "--level", level,
                        "--include-url", f"re:/benchmark/{cat}-", "--max-pages", "3000", "--rate", "0", "--time-delay", "2s",
                        "--trace", f + ".trace", "--format", "json", "--output", f + ".json"] + more,
                       stdout=subprocess.DEVNULL, stderr=open(f + ".log", "w"))
    return cat, time.time() - t


print(f"{'':13}{'found':>12}{'':>6}{'false':>10}{'':>6}{'requests':>10}{'time':>8}")
tot = [0, 0, 0, 0]
with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
    for cat, took in ex.map(scan, args.only.split(",")):
        hits = set()
        for x in json.load(open(os.path.join(out, cat + ".json")))["findings"]:
            if re.match(CATS[cat][1], x["rule_id"]):
                hits |= set(re.findall(r"BenchmarkTest\d{5}", json.dumps(x)))
        real = {n for n, r in truth[cat].items() if r}
        safe = set(truth[cat]) - real
        tp, fp = hits & real, hits & safe
        for i, v in enumerate((len(tp), len(real), len(fp), len(safe))):
            tot[i] += v
        reqs = sum(1 for _ in open(os.path.join(out, cat + ".trace")))
        print(f"{cat:13}{len(tp):>5} of {len(real):<4}{len(tp)/len(real):>5.0%}{len(fp):>4} of {len(safe):<3}{len(fp)/len(safe):>6.0%}{reqs:>10}{took:>7.0f}s", flush=True)
        if args.list:
            print("  missed:", " ".join(sorted(n[-5:] for n in real - tp)))
            print("  false:", " ".join(sorted(n[-5:] for n in fp)))
print(f"{'all':13}{tot[0]:>5} of {tot[1]:<4}{tot[0]/tot[1]:>5.0%}{tot[2]:>4} of {tot[3]:<3}{tot[2]/tot[3]:>6.0%}")
print("reports in", out)
