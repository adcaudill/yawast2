---
layout: doc
title: "Secret Token Sent to a Third Party"
permalink: /rules/privacy.leak.secret/
section: reference
rule: privacy.leak.secret
description: "A page sends a secret the site issued to a third party: a token in the page's URL (a password reset, an invitation, a magic sign-in link, an API key) or a token from the browser's storage."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>privacy.leak.secret</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/598.html">CWE-598</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/359.html">CWE-359</a></p>

## What it means

A page sends a secret the site issued to a third party: a token in the page's URL (a password reset, an invitation, a magic sign-in link, an API key) or a token from the browser's storage. Analytics and error reporting record full page URLs by default, so a token in the URL goes wherever they do, and stays usable there until it expires. yawast found the token itself in what the page sent; requests carrying it were answered in the browser and never left.

## How to fix it

Keep secrets out of URLs (put a reset token in a POST body or move it into the session on first use, then redirect to a URL without it), or scrub them before the page view is sent (a page_location or URL override for analytics, beforeSend for error reporting). Make such tokens single-use and short-lived, and send Referrer-Policy: strict-origin-when-cross-origin or stricter.

## How yawast finds it

The [`privacy.leaks`](/checks/#privacy.leaks) check (Sensitive data sent to third parties): Loads pages in the headless browser, accepts the site's cookie banner (trackers that wait for consent load only then), types made-up personal, financial, and health data into their fields, and finds it, or the scan's own password, session, and tokens, in what the page sends to analytics, session replay, error reporting, advertising, and other third parties. It runs at the safe level.

## References

- [Cross-domain leakage of password reset tokens (GitHub Security Bug Bounty)](https://bounty.github.com/2016/07/27/cross-domain-leakage-of-password-reset-tokens.html)
- [CWE-598](https://cwe.mitre.org/data/definitions/598.html)
- [CWE-359](https://cwe.mitre.org/data/definitions/359.html)

## Related findings

- [Credentials Sent to a Third Party](/rules/privacy.leak.credential/) (`privacy.leak.credential`)
- [Personal Data Sent to a Third Party](/rules/privacy.leak.pii/) (`privacy.leak.pii`)
- [Sensitive Personal Data Sent to a Third Party](/rules/privacy.leak.sensitive/) (`privacy.leak.sensitive`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
