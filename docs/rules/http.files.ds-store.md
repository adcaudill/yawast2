---
layout: doc
title: ".DS_Store File Exposed"
permalink: /rules/http.files.ds-store/
section: reference
rule: http.files.ds-store
description: "A macOS .DS_Store file is served, revealing the names of files in the directory, which may include ones not otherwise linked."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.files.ds-store</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/538.html">CWE-538</a></p>

## What it means

A macOS .DS_Store file is served, revealing the names of files in the directory, which may include ones not otherwise linked.

## How to fix it

Remove .DS_Store files from deployments and block access to dotfiles.

## How yawast finds it

The [`discovery.ds-store`](/checks/#discovery.ds-store) check (.DS_Store files): Requests /.DS_Store, reads the file and folder names it lists, follows folders to their own .DS_Store files, and seeds the crawler with the names found. It runs at the safe level.

The [`discovery.ds-store.crawled`](/checks/#discovery.ds-store.crawled) check (.DS_Store files in crawled directories): Requests .DS_Store in the directories of crawled pages (those not already checked) and reads the names it lists. It runs at the safe level.

## References

- [CWE-538](https://cwe.mitre.org/data/definitions/538.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
