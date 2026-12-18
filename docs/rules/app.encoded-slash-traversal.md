---
layout: doc
title: "Path Traversal through Encoded Slashes (CVE-2018-7490)"
permalink: /rules/app.encoded-slash-traversal/
section: reference
rule: app.encoded-slash-traversal
description: "The server serves files outside its document root when the path climbs with encoded slashes (\"..%2f\"): it checks for \"../\" before decoding them."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.encoded-slash-traversal</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/22.html">CWE-22</a></p>

## What it means

The server serves files outside its document root when the path climbs with encoded slashes ("..%2f"): it checks for "../" before decoding them. yawast read a file every system has that way. uWSGI's PHP plugin before 2.0.17 is the known case (CVE-2018-7490); its PHP plugin can run PHP files the same way. The application's source, configuration, and secrets can be read.

## How to fix it

Update the server (uWSGI to 2.0.17 or later). Reject paths whose decoded form climbs above the root, and keep the application server behind a front end that normalizes paths.

## How yawast finds it

The [`apps.encoded-traversal`](/checks/#apps.encoded-traversal) check (Path traversal through encoded slashes (CVE-2018-7490)): Requests /etc/passwd and win.ini from the root through "..%2f" (as uWSGI's PHP plugin before 2.0.17 serves them): the file in the response means files outside the document root can be read. Reads only. It runs at the safe level.

## References

- [CVE-2018-7490](https://nvd.nist.gov/vuln/detail/CVE-2018-7490)
- [uWSGI 2.0.17 release notes](https://uwsgi-docs.readthedocs.io/en/latest/Changelog-2.0.17.html)
- [CWE-22](https://cwe.mitre.org/data/definitions/22.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
