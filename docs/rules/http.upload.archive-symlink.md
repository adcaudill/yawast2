---
layout: doc
title: "Symbolic Links Followed in Archive Uploads"
permalink: /rules/http.upload.archive-symlink/
section: reference
rule: http.upload.archive-symlink
description: "The site extracted an uploaded archive holding a symbolic link to /etc/passwd, kept the link, and served what it points to: the file the link named was readable through the upload."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.archive-symlink</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/59.html">CWE-59</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/61.html">CWE-61</a></p>

## What it means

The site extracted an uploaded archive holding a symbolic link to /etc/passwd, kept the link, and served what it points to: the file the link named was readable through the upload. An attacker can read any file the server can (configuration, keys, other users' uploads), and a link to a directory can turn later uploads into writes elsewhere. OWASP ASVS asks that archives with symlinks be refused unless needed (V5.2.5). Found by http.upload-abuse, at --level dangerous.

## How to fix it

Refuse archives holding symbolic or hard links (or skip those entries) when extracting, and never serve extracted files by following links.

## How yawast finds it

The [`http.upload-abuse`](/checks/#http.upload-abuse) check (Hostile uploads (zip slip, symlinks, bombs, floods, size)): At --level dangerous, for test systems: uploads a ZIP with ../ entries (zip slip), one with a symlink to /etc/passwd, a decompression bomb, a 30,000x30,000-pixel PNG, and a 64 MiB file through each upload form, and reports what the site extracts, follows, or stores. It runs at the  level.

## References

- [OWASP ASVS 5.0 - V5.2.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x14-V5-File-Handling.md)
- [CWE-59](https://cwe.mitre.org/data/definitions/59.html)
- [CWE-61](https://cwe.mitre.org/data/definitions/61.html)

## Related findings

- [Uploaded Archives Expanded Without a Size Limit](/rules/http.upload.decompression-bomb/) (`http.upload.decompression-bomb`)
- [Image Uploads Without a Pixel Limit](/rules/http.upload.pixel-flood/) (`http.upload.pixel-flood`)
- [Large Uploads Accepted](/rules/http.upload.size-unlimited/) (`http.upload.size-unlimited`)
- [Zip Slip in Archive Uploads](/rules/http.upload.zip-slip/) (`http.upload.zip-slip`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
