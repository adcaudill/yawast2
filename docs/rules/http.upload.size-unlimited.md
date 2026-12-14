---
layout: doc
title: "Large Uploads Accepted"
permalink: /rules/http.upload.size-unlimited/
section: reference
rule: http.upload.size-unlimited
description: "The site stored, and served back, a 64 MiB upload through a form meant for images."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.size-unlimited</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/400.html">CWE-400</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/770.html">CWE-770</a></p>

## What it means

The site stored, and served back, a 64 MiB upload through a form meant for images. Without a size limit enforced before the file is read, uploads tie up the server's bandwidth, memory, and disk, and a few large ones at once can take it down. OWASP ASVS asks that only files of a size the application can process be accepted (V5.2.1). Found by http.upload-abuse, at --level dangerous.

## How to fix it

Set a maximum request body size in the web server or proxy, and a per-file limit in the upload handler that fits what the form is for (a profile photo needs a few megabytes), refusing larger uploads before reading them.

## How yawast finds it

The [`http.upload-abuse`](/checks/#http.upload-abuse) check (Hostile uploads (zip slip, symlinks, bombs, floods, size)): At --level dangerous, for test systems: uploads a ZIP with ../ entries (zip slip), one with a symlink to /etc/passwd, a decompression bomb, a 30,000x30,000-pixel PNG, and a 64 MiB file through each upload form, and reports what the site extracts, follows, or stores. It runs at the  level.

## References

- [OWASP ASVS 5.0 - V5.2.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x14-V5-File-Handling.md)
- [CWE-400](https://cwe.mitre.org/data/definitions/400.html)
- [CWE-770](https://cwe.mitre.org/data/definitions/770.html)

## Related findings

- [Symbolic Links Followed in Archive Uploads](/rules/http.upload.archive-symlink/) (`http.upload.archive-symlink`)
- [Uploaded Archives Expanded Without a Size Limit](/rules/http.upload.decompression-bomb/) (`http.upload.decompression-bomb`)
- [Image Uploads Without a Pixel Limit](/rules/http.upload.pixel-flood/) (`http.upload.pixel-flood`)
- [Zip Slip in Archive Uploads](/rules/http.upload.zip-slip/) (`http.upload.zip-slip`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
