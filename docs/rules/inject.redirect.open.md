---
layout: doc
title: "Open Redirect"
permalink: /rules/inject.redirect.open/
section: reference
rule: inject.redirect.open
description: "A parameter sends the browser to any URL it is given, by a Location header, a meta refresh, or a script."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.redirect.open</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

A parameter sends the browser to any URL it is given, by a Location header, a meta refresh, or a script. Phishing links can then start on this trusted site and land on an attacker's; in OAuth and SSO flows, redirects to attacker hosts can leak tokens. The input may be the path (a server redirecting //host, or a directory, as written) or the Referer of a redirect back to where the visitor came from.

## Impact

Links on your trusted domain send users to a site of the attacker's choice: phishing pages that look like yours, malware downloads, or, in OAuth and single sign-on flows, a host that receives users' tokens.

## How it works

The application redirects to a URL taken from a parameter (`?next=`,
`?url=`, `?returnTo=`) without checking where it points. yawast confirms a
redirect to a host of its choosing, by the `Location` header, a meta refresh,
or script.

## How to fix it

Redirect only to paths on your own site, or to an allowlist of hosts:

```python
from urllib.parse import urlparse
target = request.args.get("next", "/")
u = urlparse(target)
if u.scheme or u.netloc or not target.startswith("/") or target.startswith("//"):
    target = "/"
```

Watch for `//evil.example` and `/\evil.example`, which browsers treat as
other hosts. Better, pass an identifier (`?next=orders`) and map it to a path.

## How yawast finds it

The [`inject.redirect`](/checks/#inject.redirect) check (Open redirect): Sends a URL on a marker host through redirect-like parameters and confirms a redirect to it (Location header, meta refresh, or script). It runs at the safe level.

## References

- [OWASP - Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

## Related findings

- [Open Redirect Behind an Anti-Forgery Token](/rules/inject.redirect.open.form/) (`inject.redirect.open.form`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
