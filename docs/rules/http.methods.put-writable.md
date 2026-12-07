---
layout: doc
title: "Files Can Be Written With PUT"
permalink: /rules/http.methods.put-writable/
section: reference
rule: http.methods.put-writable
description: "The server stores a file sent with PUT to a new path in this directory and serves it back: anyone can place content on the site, from defacement and phishing pages to scripts the server may run."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.methods.put-writable</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/434.html">CWE-434</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/650.html">CWE-650</a></p>

## What it means

The server stores a file sent with PUT to a new path in this directory and serves it back: anyone can place content on the site, from defacement and phishing pages to scripts the server may run. Found by putting a text file with a random name and a random string, which was then deleted (the evidence says if the server refused).

## How to fix it

Disable PUT and DELETE (and WebDAV) where they aren't needed: remove dav_methods in nginx, Dav On in Apache httpd, and keep Tomcat's default servlet readonly. Where uploads are needed, require authentication and serve the uploaded files from a domain or path that runs nothing.

## How yawast finds it

The [`http.put`](/checks/#http.put) check (Files written with PUT): PUTs a text file with a random name and content in the target's directory, the root, and crawled directories, requests it to see whether it was stored, and deletes it. It runs at the intrusive level.

## References

- [CWE-434](https://cwe.mitre.org/data/definitions/434.html)
- [CWE-650](https://cwe.mitre.org/data/definitions/650.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
