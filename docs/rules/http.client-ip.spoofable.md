---
layout: doc
title: "Client Address Taken From a Header"
permalink: /rules/http.client-ip.spoofable/
section: reference
rule: http.client-ip.spoofable
description: "The application takes the client's address from a header the client sends (X-Forwarded-For, X-Real-IP, ...): a page showed the made-up address sent in it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.client-ip.spoofable</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/290.html">CWE-290</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/348.html">CWE-348</a></p>

## What it means

The application takes the client's address from a header the client sends (X-Forwarded-For, X-Real-IP, ...): a page showed the made-up address sent in it. Anyone can then set the address it logs, rate-limits sign-in attempts by, or allows by (an admin area open to an office's or localhost's address).

## How to fix it

Take the client's address from the connection, or from a header only when the request came through a proxy you run (and then from the entry your proxy added, the last one), as a framework's trusted-proxy setting does.

## How yawast finds it

The [`http.client-ip`](/checks/#http.client-ip) check (Client address taken from a header): Asks pages that show an address again with a made-up address in each header proxies pass the client's address in (X-Forwarded-For, X-Real-IP, ...), and reports one that shows it. It runs at the safe level.

## References

- [MDN - X-Forwarded-For (security and privacy concerns)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For#security_and_privacy_concerns)
- [CWE-290](https://cwe.mitre.org/data/definitions/290.html)
- [CWE-348](https://cwe.mitre.org/data/definitions/348.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
