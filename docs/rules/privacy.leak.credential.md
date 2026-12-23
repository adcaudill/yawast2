---
layout: doc
title: "Credentials Sent to a Third Party"
permalink: /rules/privacy.leak.credential/
section: reference
rule: privacy.leak.credential
description: "A page sends a password or a session token to another company's service: analytics, session replay, error reporting, advertising, or another third party (or a vendor's endpoint proxied through the site)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>privacy.leak.credential</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/359.html">CWE-359</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/201.html">CWE-201</a></p>

## What it means

A page sends a password or a session token to another company's service: analytics, session replay, error reporting, advertising, or another third party (or a vendor's endpoint proxied through the site). Whoever can read that service's data (its staff, everyone with access to the site's account there, anyone who breaches it) can sign in as the user, and session replay and error reports are often kept for months. yawast typed a made-up password into the page, or watched for the scan's own password and session, and found it in what the page sent; requests carrying the scan's own secrets were answered in the browser and never left. The evidence names the vendor, the field, and how the value was written (the decodings that found it).

## How to fix it

Keep credentials out of what third-party scripts can read and send: mask every input in session replay (and never unmask password fields), don't pass form data or request objects to track(), identify(), or error reporters' context, strip Authorization headers and cookies from error reports (Sentry's sendDefaultPii off, beforeSend scrubbing), and keep tokens out of URLs, page titles, and the DOM. Expire the sessions and change the passwords that were sent.

## How yawast finds it

The [`privacy.leaks`](/checks/#privacy.leaks) check (Sensitive data sent to third parties): Loads pages in the headless browser, accepts the site's cookie banner (trackers that wait for consent load only then), types made-up personal, financial, and health data into their fields, and finds it, or the scan's own password, session, and tokens, in what the page sends to analytics, session replay, error reporting, advertising, and other third parties. It runs at the safe level.

## References

- [OWASP Top 10 Privacy Risks (P2, Operator-sided Data Leakage)](https://owasp.org/www-project-top-10-privacy-risks/)
- [No boundaries for credentials: password leaks to Mixpanel and session replay companies (Princeton CITP)](https://blog.citp.princeton.edu/?p=13616)
- [CWE-359](https://cwe.mitre.org/data/definitions/359.html)
- [CWE-201](https://cwe.mitre.org/data/definitions/201.html)

## Related findings

- [Personal Data Sent to a Third Party](/rules/privacy.leak.pii/) (`privacy.leak.pii`)
- [Secret Token Sent to a Third Party](/rules/privacy.leak.secret/) (`privacy.leak.secret`)
- [Sensitive Personal Data Sent to a Third Party](/rules/privacy.leak.sensitive/) (`privacy.leak.sensitive`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
