---
layout: doc
title: "Sensitive Personal Data Sent to a Third Party"
permalink: /rules/privacy.leak.sensitive/
section: reference
rule: privacy.leak.sensitive
description: "A page sends what a user types into a field asking for sensitive data to a third party: a government ID (Social Security number, passport, tax ID), a payment card or bank account number, or health information."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>privacy.leak.sensitive</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/359.html">CWE-359</a></p>

## What it means

A page sends what a user types into a field asking for sensitive data to a third party: a government ID (Social Security number, passport, tax ID), a payment card or bank account number, or health information. Sharing these with analytics or session replay can breach HIPAA, PCI DSS, and data protection law, and puts them in systems not built to protect them. yawast typed a made-up value into the field (the field's name, label, or autocomplete hint said what it is for) and found it in what the page sent.

## How to fix it

Mask or exclude these fields in session replay and analytics (rrweb's maskAllInputs, data-private / data-hj-suppress / fs-exclude classes, the vendor's privacy settings), don't send form values in events, and scrub error reports. Where the law requires an agreement with the vendor (a HIPAA business associate agreement, PCI scope), have one or don't send the data.

## How yawast finds it

The [`privacy.leaks`](/checks/#privacy.leaks) check (Sensitive data sent to third parties): Loads pages in the headless browser, accepts the site's cookie banner (trackers that wait for consent load only then), types made-up personal, financial, and health data into their fields, and finds it, or the scan's own password, session, and tokens, in what the page sends to analytics, session replay, error reporting, advertising, and other third parties. It runs at the safe level.

## References

- [HHS guidance on online tracking technologies by HIPAA covered entities](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/hipaa-online-tracking/index.html)
- [CWE-359](https://cwe.mitre.org/data/definitions/359.html)

## Related findings

- [Credentials Sent to a Third Party](/rules/privacy.leak.credential/) (`privacy.leak.credential`)
- [Personal Data Sent to a Third Party](/rules/privacy.leak.pii/) (`privacy.leak.pii`)
- [Secret Token Sent to a Third Party](/rules/privacy.leak.secret/) (`privacy.leak.secret`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
