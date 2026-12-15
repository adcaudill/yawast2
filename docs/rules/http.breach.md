---
layout: doc
title: "BREACH (Compressed Responses With a Secret and Reflected Input)"
permalink: /rules/http.breach/
section: reference
rule: http.breach
description: "Over HTTPS, a page is compressed with gzip or deflate, and its body holds both a secret (an anti-forgery token) and a value from the request (a query parameter)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.breach</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/203.html">CWE-203</a></p>

## What it means

Over HTTPS, a page is compressed with gzip or deflate, and its body holds both a secret (an anti-forgery token) and a value from the request (a query parameter). An attacker who can make the victim's browser send such requests (from any site), and can watch the encrypted traffic's sizes, guesses the secret a character at a time: a guess that matches compresses better, and the response shrinks (BREACH, CVE-2013-3587). TLS can't hide lengths, so encryption doesn't help.

## How to fix it

Don't compress responses that carry secrets together with request input: turn compression off for them, or mask the token on every response (XOR it with a fresh random value, as Rails and Django do), separate secrets from reflected input, and require SameSite cookies so cross-site requests carry no session. Rate-limiting requests helps too.

## How yawast finds it

The [`http.breach`](/checks/#http.breach) check (BREACH (HTTP compression)): Fetches HTTPS pages that hold an anti-forgery token again, asking for gzip, with a marker in a query parameter, and reports those compressed with the marker and the token in the same body. It runs at the safe level.

## References

- [BREACH (Wikipedia)](https://en.wikipedia.org/wiki/BREACH)
- [CVE-2013-3587](https://www.cve.org/CVERecord?id=CVE-2013-3587)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-203](https://cwe.mitre.org/data/definitions/203.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
