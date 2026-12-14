---
layout: doc
title: "Signed-In Data in a Script (Cross-Site Script Inclusion)"
permalink: /rules/auth.xssi/
section: reference
rule: auth.xssi
description: "A script of the site's names the signed-in account (its username or email address) when fetched with the session, and not without it: the script carries the user's data."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.xssi</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/346.html">CWE-346</a></p>

## What it means

A script of the site's names the signed-in account (its username or email address) when fetched with the session, and not without it: the script carries the user's data. Any website can include a script with a &lt;script&gt; tag, and the visitor's browser sends the site's cookies with that request, so a page on another site runs the script as the user and reads the values it defines (cross-site script inclusion). OWASP ASVS asks that data requiring authorization not be in script responses (V3.5.7).

## How to fix it

Serve user data as JSON from an API (with Content-Type: application/json and X-Content-Type-Options: nosniff), fetched by the page's own script, never as JavaScript; keep scripts static and the same for every user, and check Sec-Fetch-Dest or a token on endpoints that must stay scripts.

## How yawast finds it

The [`auth.xssi`](/checks/#auth.xssi) check (Cross-site script inclusion): In signed-in scans, finds the site's scripts that name the signed-in account (its username or email address) with the session and not without it: another site's page can include them and read it. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V3.5.7](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-346](https://cwe.mitre.org/data/definitions/346.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
