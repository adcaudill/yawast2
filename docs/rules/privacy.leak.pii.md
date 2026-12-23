---
layout: doc
title: "Personal Data Sent to a Third Party"
permalink: /rules/privacy.leak.pii/
section: reference
rule: privacy.leak.pii
description: "A page sends what a user types into a field asking for personal data (an email address, a phone number, a name, a postal address, a date of birth, a username) to a third party."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>privacy.leak.pii</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/359.html">CWE-359</a></p>

## What it means

A page sends what a user types into a field asking for personal data (an email address, a phone number, a name, a postal address, a date of birth, a username) to a third party. This is sometimes intended (an analytics identify call, a support chat), but often isn't: session replay recording every input, or form values attached to events. yawast typed a made-up value into the field and found it, unhashed, in what the page sent. Hashed identifiers (ad pixels' matching) are recorded as observations.

## How to fix it

Check that the vendor is meant to receive it and that the privacy policy says so; otherwise mask the field in session replay and leave form values out of events.

## How yawast finds it

The [`privacy.leaks`](/checks/#privacy.leaks) check (Sensitive data sent to third parties): Loads pages in the headless browser, accepts the site's cookie banner (trackers that wait for consent load only then), types made-up personal, financial, and health data into their fields, and finds it, or the scan's own password, session, and tokens, in what the page sends to analytics, session replay, error reporting, advertising, and other third parties. It runs at the safe level.

## References

- [CWE-359](https://cwe.mitre.org/data/definitions/359.html)

## Related findings

- [Credentials Sent to a Third Party](/rules/privacy.leak.credential/) (`privacy.leak.credential`)
- [Secret Token Sent to a Third Party](/rules/privacy.leak.secret/) (`privacy.leak.secret`)
- [Sensitive Personal Data Sent to a Third Party](/rules/privacy.leak.sensitive/) (`privacy.leak.sensitive`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
