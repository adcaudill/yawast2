#!/usr/bin/env python3
"""Writes sources.json: the OWASP Top 10 (2025 and 2021) and OWASP API
Security Top 10 (2023) categories with the CWEs OWASP maps to each (from
the "List of Mapped CWEs" in each category's page, or every CWE an API
category's page cites), and the CWE Top 25 (2025: MITRE's view 1435, whose
members are in rank order) with each weakness's name. Run from the
repository root, with network access:

    python3 scripts/cwe-schemes/fetch.py
"""
import datetime, json, re, urllib.request

OUT = "scripts/cwe-schemes/sources.json"
UA = {"User-Agent": "yawast-data-update"}


def get(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120).read().decode()


def ghlist(repo, path):
    return [e["name"] for e in json.loads(get(f"https://api.github.com/repos/{repo}/contents/{path}"))]


def raw(repo, path):
    return get(f"https://raw.githubusercontent.com/{repo}/master/{path}")


def top10(year):
    out = {}
    for name in sorted(ghlist("OWASP/Top10", f"{year}/docs/en")):
        m = re.match(r"(A(0[1-9]|10))_", name)
        if not m:
            continue
        s = raw("OWASP/Top10", f"{year}/docs/en/{name}")
        head = re.search(r"^#\s+(.+)$", s, re.M).group(1)
        title = re.match(r"A\d\d:\d{4}\s*[–-]?\s*(.+?)\s*(!\[|$)", head).group(1).strip()
        i = s.lower().find("list of mapped cwes")
        cwes = sorted({int(x) for x in re.findall(r"CWE-(\d+)", s[i:])}) if i >= 0 else []
        out[m.group(1)] = {"title": title, "cwes": cwes,
                           "url": f"https://owasp.org/Top10/{year}/{name[:-3]}/" if year == "2025" else f"https://owasp.org/Top10/{name[:-3]}/"}
    return out


def api10():
    out = {}
    for name in sorted(ghlist("OWASP/API-Security", "editions/2023/en")):
        if not re.match(r"0xa[0-9a]-", name):
            continue
        s = raw("OWASP/API-Security", f"editions/2023/en/{name}")
        m = re.match(r"(API\d+):2023\s+(.+)", re.search(r"^#\s+(.+)$", s, re.M).group(1).strip())
        out[m.group(1)] = {"title": m.group(2), "cwes": sorted({int(x) for x in re.findall(r"CWE-(\d+)", s)}),
                           "url": f"https://owasp.org/API-Security/editions/2023/en/{name[:-3]}/"}
    return out


def top25(view):
    members = [m["CweID"] for m in json.loads(get(f"https://cwe-api.mitre.org/api/v1/cwe/view/{view}"))["Views"][0]["Members"]]
    names = {w["ID"]: w["Name"] for w in json.loads(get("https://cwe-api.mitre.org/api/v1/cwe/weakness/" + ",".join(members)))["Weaknesses"]}
    return {f"CWE-{c}": {"rank": i + 1, "title": names[c], "cwes": [int(c)], "url": f"https://cwe.mitre.org/data/definitions/{c}.html"}
            for i, c in enumerate(members)}


data = {
    "fetched": datetime.date.today().isoformat(),
    "sources": {
        "owasp-top10": "https://github.com/OWASP/Top10/tree/master/2025/docs/en",
        "owasp-top10-2021": "https://github.com/OWASP/Top10/tree/master/2021/docs/en",
        "cwe-top25": "https://cwe.mitre.org/data/definitions/1435.html (CWE REST API, view 1435)",
        "owasp-api": "https://github.com/OWASP/API-Security/tree/master/editions/2023/en",
    },
    "owasp-top10": top10("2025"),
    "owasp-top10-2021": top10("2021"),
    "cwe-top25": top25(1435),
    "owasp-api": api10(),
}
json.dump(data, open(OUT, "w"), indent=1)
print(OUT + ": " + ", ".join(f"{k} {len(v)}" for k, v in data.items() if isinstance(v, dict) and k != "sources"))
