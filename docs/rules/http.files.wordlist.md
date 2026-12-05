---
layout: doc
title: "Unlinked Content Found"
permalink: /rules/http.files.wordlist/
section: reference
rule: http.files.wordlist
description: "Requesting a common file or directory name returned content that no crawled page links to."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.files.wordlist</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/538.html">CWE-538</a></p>

## What it means

Requesting a common file or directory name returned content that no crawled page links to. Unlinked content is often forgotten: old versions, test pages, administrative tools, or files that were never meant to be public.

## How to fix it

Review the content and remove or restrict anything that should not be public.

## How yawast finds it

The [`discovery.wordlist.results`](/checks/#discovery.wordlist.results) check (Unlinked content found by wordlists): Reports content found by the discovery.wordlist checks that the crawl did not find linked (no requests; nothing to report unless a wordlist check ran). It runs at the passive level.

## References

- [CWE-538](https://cwe.mitre.org/data/definitions/538.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
