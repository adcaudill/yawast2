#!/usr/bin/env python3
"""Writes internal/rules/catalog/compliance/nist-800-53.yaml and
dev-docs/nist-800-53.md from mapping.py, with control titles from NIST's
OSCAL catalog of SP 800-53 Rev. 5 (downloaded, or the file given as the
first argument). Run from the repository root:

    python3 scripts/nist80053/generate.py [catalog.json]
"""
import fnmatch, glob, json, os, re, sys, tempfile, urllib.request
from collections import Counter, OrderedDict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mapping import CONTROLS  # noqa: E402

CATALOG_URL = ("https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/"
               "NIST_SP-800-53_rev5_catalog.json")
YAML_OUT = "internal/rules/catalog/compliance/nist-800-53.yaml"
DOC_OUT = "dev-docs/nist-800-53.md"
ICON = {"covered": "✅", "partly": "🟡", "gap": "❌", "no": "⛔"}


def load_catalog():
    if len(sys.argv) > 1:
        return json.load(open(sys.argv[1]))["catalog"]
    with tempfile.NamedTemporaryFile(suffix=".json") as f:
        req = urllib.request.Request(CATALOG_URL, headers={"User-Agent": "yawast-data-update"})
        f.write(urllib.request.urlopen(req, timeout=300).read())
        f.flush()
        return json.load(open(f.name))["catalog"]


cat = load_catalog()
idx = {}


def walk(cs):
    for c in cs:
        idx[c["id"]] = c
        walk(c.get("controls", []))


for g in cat["groups"]:
    walk(g.get("controls", []))
version = cat["metadata"].get("version", "")
modified = cat["metadata"].get("last-modified", "")[:10]


def title(cid):
    m = re.match(r"([A-Z]+)-(\d+)(?:\((\d+)\))?$", cid)
    base = f"{m.group(1).lower()}-{m.group(2)}"
    t = idx[base]["title"]
    return t + " | " + idx[base + "." + m.group(3)]["title"] if m.group(3) else t


rules = []
for f in glob.glob("internal/rules/catalog/*.yaml"):
    rules += re.findall(r"^  - id: (\S+)$", open(f).read(), re.M)
mapped, bad = set(), []
for cid, _, status, note, pats in CONTROLS:
    for p in pats:
        hit = [r for r in rules if fnmatch.fnmatchcase(r, p)]
        if not hit:
            bad.append(f"{cid}: {p}")
        mapped |= set(hit)
if bad:
    sys.exit("patterns matching no rule:\n  " + "\n  ".join(bad))
unmapped = sorted(set(rules) - mapped)
counts = Counter(s for _, _, s, _, _ in CONTROLS)
tested = counts["covered"] + counts["partly"]

# The scheme.
q = lambda s: json.dumps(s, ensure_ascii=False)  # noqa: E731
out = [f"""# NIST SP 800-53 Rev. 5.2.0 controls an external scan can show a potential
# failure of, the rules whose findings show it, and notable controls it
# can't observe (or yawast doesn't test yet). A finding under a control is
# a potential failure for an assessor to confirm; no findings under one is
# not implementation of it. Titles are NIST's (the OSCAL catalog). Written
# by scripts/nist80053/generate.py from its mapping.py: edit that, not this.
scheme: nist-800-53
name: NIST SP 800-53
version: "Rev. 5.2.0"
url: https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
notice: >-
  Findings are framed by the NIST SP 800-53 Rev. 5 controls they may show a
  failure of, for an assessor or the system's owner to confirm. Most of
  SP 800-53's controls are policy, process, and internals no scan can
  observe: controls without findings aren't shown to be implemented, and
  those an external scan can't observe (or yawast doesn't test yet) are
  listed as not testable by yawast. The rest of the catalog isn't listed.
requirements:"""]
for cid, _, status, note, pats in CONTROLS:
    testable = status in ("covered", "partly")
    out.append(f"  - id: {q(cid)}\n    title: {q(title(cid))}\n    testable: {'true' if testable else 'false'}\n    note: {q(note)}")
    if testable:
        out.append("    rules: [" + ", ".join(pats) + "]")
    out.append("")
open(YAML_OUT, "w").write("\n".join(out).rstrip() + "\n")

# The document.
fam_names = {g["id"].upper(): g["title"] for g in cat["groups"]}
fams = OrderedDict()
for cid, _, s, _, _ in CONTROLS:
    fams.setdefault(cid.split("-")[0], Counter())[s] += 1
d = [open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "intro.md")).read().rstrip(), ""]
d.append("## Summary\n")
d.append(f"{len(CONTROLS)} controls are listed: {counts['covered']} ✅, {counts['partly']} 🟡, {counts['gap']} ❌, "
         f"{counts['no']} ⛔. {len(mapped)} of yawast's {len(rules)} rules map to at least one control; the rest are "
         "informational (inventory, detected products) or hardening beyond what a control requires (OAuth's level 3 "
         "recommendations, BIMI, ECH).\n")
d.append("| Family | ✅ | 🟡 | ❌ | ⛔ |\n|---|---|---|---|---|")
for f, cc in fams.items():
    d.append(f"| {f} {fam_names[f]} | {cc['covered'] or ''} | {cc['partly'] or ''} | {cc['gap'] or ''} | {cc['no'] or ''} |")
d.append("")
d.append(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "next.md")).read().rstrip())
d.append("")
d.append("## Controls\n")
d.append("| Control | Title | Status | What yawast checks | Rules |\n|---|---|---|---|---|")
for cid, _, s, n, pats in CONTROLS:
    rl = ", ".join("`" + p + "`" for p in pats) if pats else "–"
    d.append(f"| {cid} | {title(cid)} | {ICON[s]} | {n} | {rl} |")
d.append("")
d.append("## Rules not mapped\n")
d.append("These rules show no control's failure on their own: " + ", ".join("`" + r + "`" for r in unmapped) + ".\n")
d.append(f"""## Sources

- NIST SP 800-53 Rev. 5.2.0, OSCAL catalog (`usnistgov/oscal-content`,
  `nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json`, version
  {version}, last modified {modified}): control IDs, titles, and statements.
- NIST SP 800-52 Rev. 2 for TLS (TLS 1.2 and later, TLS 1.3 support), cited
  under SC-8(1).
""")
open(DOC_OUT, "w").write("\n".join(d))
print(f"{len(CONTROLS)} controls ({tested} tested), {len(mapped)} of {len(rules)} rules mapped; wrote {YAML_OUT} and {DOC_OUT}")
