---
layout: doc
title: "Files Can Be Written With PUT"
permalink: /rules/http.methods.put-writable/
section: reference
rule: http.methods.put-writable
description: "The server stores a file sent with PUT to a new path and serves it back: anyone can place content on the site, from defacement and phishing pages to scripts the server may run."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.methods.put-writable</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/434.html">CWE-434</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/650.html">CWE-650</a></p>

## What it means

The server stores a file sent with PUT to a new path and serves it back: anyone can place content on the site, from defacement and phishing pages to scripts the server may run. Found by putting a file with a random name and random text, which was then deleted.

## How to fix it

Disable PUT (and WebDAV) on the server, or require authentication for it.

## How yawast finds it

The [`http.methods.probe`](/checks/#http.methods.probe) check (HTTP methods accepted): Sends an invented method, then methods that change nothing, to find those the server accepts without advertising them, and tries PUT and DELETE on a new file of its own (off by default). It runs at the intrusive level, off by default (run it with `--enable http.methods.probe`).

## References

- [CWE-434](https://cwe.mitre.org/data/definitions/434.html)
- [CWE-650](https://cwe.mitre.org/data/definitions/650.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
