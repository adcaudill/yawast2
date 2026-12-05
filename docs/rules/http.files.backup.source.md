---
layout: doc
title: "Backup File Discloses Source Code"
permalink: /rules/http.files.backup.source/
section: reference
rule: http.files.backup.source
description: "A backup or editor copy of a server-side page (such as page.php.bak, page.aspx~, or a Vim swap file) is served as a file, not executed, revealing the page's source code, which can include credentials, internal paths, and logic useful to an attacker."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.files.backup.source</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/530.html">CWE-530</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/540.html">CWE-540</a></p>

## What it means

A backup or editor copy of a server-side page (such as page.php.bak, page.aspx~, or a Vim swap file) is served as a file, not executed, revealing the page's source code, which can include credentials, internal paths, and logic useful to an attacker.

## How to fix it

Remove the file, and keep editors and deployment tools from leaving copies in the web root (or block such extensions in the server).

## How yawast finds it

The [`discovery.backups`](/checks/#discovery.backups) check (Backup files): Requests backup and editor copies of crawled pages, archives of crawled directories, and site archives and database dumps in the web root. Off by default: it sends many requests. It runs at the safe level, off by default (run it with `--enable discovery.backups`).

## References

- [CWE-530](https://cwe.mitre.org/data/definitions/530.html)
- [CWE-540](https://cwe.mitre.org/data/definitions/540.html)

## Related findings

- [Backup Copy of a Page Exposed](/rules/http.files.backup/) (`http.files.backup`)
- [Backup Archive or Database Dump Exposed](/rules/http.files.backup.archive/) (`http.files.backup.archive`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
