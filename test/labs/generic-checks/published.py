"""Scores a scan on an application's published flaws, for the labs that hold
an older release. Each lab's score.py lists its flaws, with the request that
shows each works, and calls main:

  score.py --prove       shows that each flaw works in this release
  score.py REPORT.json   shows which of them the scan found"""
import collections
import json
import re
import sys
import urllib.parse

TAG = "<b yw1>"

# kind is the rule's family (xss, sqli); request takes a signed-in session and
# returns (status, url, body); shows is what its body must hold: a pattern, or
# a function of the session and body.
Flaw = collections.namedtuple("Flaw", "cve kind page param request shows")


def quote(v):
    return urllib.parse.quote(v)


def prove(flaws, session):
    ok = 0
    for f in flaws:
        body = f.request(session)[2]
        works = bool(re.search(f.shows, body)) if isinstance(f.shows, str) else f.shows(session, body)
        ok += works
        print("works" if works else "NO   ", f.cve, f.page, f.param)
    print(f"{ok} of {len(flaws)} work")


def score(flaws, report):
    with open(report) as fh:
        found = json.load(fh)["findings"]
    hits, got = 0, set()
    for f in flaws:
        rules = set()
        for x in found:
            loc = x["location"]
            param = re.sub(r"\[.*", "", loc.get("parameter") or "").lower()
            if x["rule_id"].startswith("inject." + f.kind) and param == f.param.lower() and urllib.parse.urlsplit(loc["url"]).path == f.page:
                rules.add(x["rule_id"])
                got.add(id(x))
        hits += bool(rules)
        print("found " if rules else "missed", f.cve, f.page, f.param, " ".join(sorted(rules)))
    print(f"{hits} of {len(flaws)} found")
    print("\nOther injection findings, to look at by hand:")
    for x in found:
        if x["rule_id"].startswith("inject.") and id(x) not in got:
            print("  ", x["rule_id"], x["confidence"], x["location"]["url"][:110], x["location"].get("parameter"))


def main(flaws, session):
    """session signs in, and is called only to prove the flaws."""
    if sys.argv[1:] == ["--prove"]:
        prove(flaws, session())
    else:
        score(flaws, sys.argv[1])
