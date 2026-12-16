# yawast and NIST SP 800-53

How yawast's checks map to [NIST SP 800-53 Rev. 5.2.0](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final),
for `--compliance nist-800-53`, and what to build next. The control IDs and
titles are NIST's own, from its OSCAL catalog (Rev. 5.2.0, 1,014 active
controls and enhancements). This document and the scheme file,
`internal/rules/catalog/compliance/nist-800-53.yaml`, are written by
`scripts/nist80053/generate.py` from its `mapping.py`: edit those, then run it.

SP 800-53 is a catalog for whole systems and organizations: most of it is
policy, process, personnel, physical security, and internals that no scan
can observe. This mapping lists the controls an external scan can show a
potential failure of, and the notable ones it can't, with why:

- ✅ **covered**: yawast tests the control as far as an outside scan can
  (some of it only in signed-in scans, with `--auth` or `--config`, or at
  `--level intrusive`).
- 🟡 **partly**: yawast tests part of the control. The note says which part.
- ❌ **nothing yet**: a scan could test it, and yawast doesn't.
- ⛔ **can't be observed**: the control is a practice, a document, or an
  internal mechanism; listed because people ask.

A ✅ is not implementation of the control. It means yawast reports the
failures it can see; a clean result says it found none.

