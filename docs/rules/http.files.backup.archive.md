---
layout: doc
title: "Backup Archive or Database Dump Exposed"
permalink: /rules/http.files.backup.archive/
section: reference
rule: http.files.backup.archive
description: "An archive (zip, tar, gzip, rar, 7z) or database dump is served from the web root, usually a backup of the site or a directory."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.files.backup.archive</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/530.html">CWE-530</a></p>

## What it means

An archive (zip, tar, gzip, rar, 7z) or database dump is served from the web root, usually a backup of the site or a directory. Archives of a site typically contain its source code, configuration, and credentials; dumps contain its data.

## How to fix it

Remove the file, keep backups outside the web root, and rotate any credentials it may contain.

## How yawast finds it

The [`discovery.backups`](/checks/#discovery.backups) check (Backup files): Requests backup and editor copies of crawled pages, archives of crawled directories, and site archives and database dumps in the web root. Off by default: it sends many requests. It runs at the safe level, off by default (run it with `--enable discovery.backups`).

## References

- [CWE-530](https://cwe.mitre.org/data/definitions/530.html)

## Related findings

- [Backup Copy of a Page Exposed](/rules/http.files.backup/) (`http.files.backup`)
- [Backup File Discloses Source Code](/rules/http.files.backup.source/) (`http.files.backup.source`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
