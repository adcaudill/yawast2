---
layout: doc
title: "Zip Slip in Archive Uploads"
permalink: /rules/http.upload.zip-slip/
section: reference
rule: http.upload.zip-slip
description: "The site extracts uploaded archives without checking their entries' names: an entry named ../name was written above the directory the archive was extracted to (yawast's held a random marker, and was served from there)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.zip-slip</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/22.html">CWE-22</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/29.html">CWE-29</a></p>

## What it means

The site extracts uploaded archives without checking their entries' names: an entry named ../name was written above the directory the archive was extracted to (yawast's held a random marker, and was served from there). An attacker's archive can then write anywhere the server can: over the site's own scripts, templates, or configuration, which usually means running code. OWASP ASVS asks that extraction ignore the paths users provide (V5.3.3). Found by http.upload-abuse, at --level dangerous.

## How to fix it

When extracting, resolve each entry's path and refuse any that end up outside the target directory (after cleaning ../ and absolute paths), or use a library that does; better, don't extract users' archives on the web server at all.

## How yawast finds it

The [`http.upload-abuse`](/checks/#http.upload-abuse) check (Hostile uploads (zip slip, symlinks, bombs, floods, size)): At --level dangerous, for test systems: uploads a ZIP with ../ entries (zip slip), one with a symlink to /etc/passwd, a decompression bomb, a 30,000x30,000-pixel PNG, and a 64 MiB file through each upload form, and reports what the site extracts, follows, or stores. It runs at the  level.

## References

- [Snyk - Zip Slip](https://security.snyk.io/research/zip-slip-vulnerability)
- [OWASP ASVS 5.0 - V5.3.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x14-V5-File-Handling.md)
- [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
- [CWE-29](https://cwe.mitre.org/data/definitions/29.html)

## Related findings

- [Symbolic Links Followed in Archive Uploads](/rules/http.upload.archive-symlink/) (`http.upload.archive-symlink`)
- [Uploaded Archives Expanded Without a Size Limit](/rules/http.upload.decompression-bomb/) (`http.upload.decompression-bomb`)
- [Image Uploads Without a Pixel Limit](/rules/http.upload.pixel-flood/) (`http.upload.pixel-flood`)
- [Large Uploads Accepted](/rules/http.upload.size-unlimited/) (`http.upload.size-unlimited`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
