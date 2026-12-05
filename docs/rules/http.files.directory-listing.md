---
layout: doc
title: "Directory Listing Enabled"
permalink: /rules/http.files.directory-listing/
section: reference
rule: http.files.directory-listing
description: "The server generates a listing of a directory's contents."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.files.directory-listing</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/548.html">CWE-548</a></p>

## What it means

The server generates a listing of a directory's contents. Listings reveal files that are not linked (backups, configuration, uploads, source) and the structure of the application.

## How to fix it

Disable automatic directory indexes (Apache: Options -Indexes; nginx: autoindex off; IIS: directoryBrowse enabled="false") or add an index page.

## How yawast finds it

The [`http.directory-listing`](/checks/#http.directory-listing) check (Directory listing): Looks for server-generated directory listings on collected pages and on the directories of crawled pages. It runs at the safe level.

## References

- [CWE-548](https://cwe.mitre.org/data/definitions/548.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
