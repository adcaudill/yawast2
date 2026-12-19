---
layout: doc
title: "Overlapping Byte Ranges Answered in Full"
permalink: /rules/http.range.amplified/
section: reference
rule: http.range.amplified
description: "Asked for the whole of a small file many times over in one Range header (bytes=0-,0-,...), the server sent the file once for each range, in a multipart answer many times the file's size, rather than merging the overlapping ranges or refusing them."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.range.amplified</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/400.html">CWE-400</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/405.html">CWE-405</a></p>

## What it means

Asked for the whole of a small file many times over in one Range header (bytes=0-,0-,...), the server sent the file once for each range, in a multipart answer many times the file's size, rather than merging the overlapping ranges or refusing them. One small request makes the server send far more: an attacker multiplies a denial of service (bandwidth, memory). Rack's Rack::Files before 2.2.8.1 and 3.0.9.1 (CVE-2024-26141) and Apache httpd before 2.2.20 (CVE-2011-3192, "Apache Killer") did this.

## How to fix it

Update the server (Rack 2.2.8.1, 3.0.9.1 or later), or have the front end merge overlapping ranges, refuse requests with many of them, or ignore Range for small files.

## How yawast finds it

The [`http.range-amplification`](/checks/#http.range-amplification) check (Overlapping byte ranges answered in full): Asks a small static file for the whole file 20 times in one Range header: a multipart answer many times the file's size means overlapping ranges aren't merged or refused. It runs at the safe level.

## References

- [GHSA-xj5v-6v4g-jfw6 (CVE-2024-26141)](https://github.com/advisories/GHSA-xj5v-6v4g-jfw6)
- [RFC 9110 - Range requests (overlapping ranges)](https://www.rfc-editor.org/rfc/rfc9110#section-14.2)
- [CWE-400](https://cwe.mitre.org/data/definitions/400.html)
- [CWE-405](https://cwe.mitre.org/data/definitions/405.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
