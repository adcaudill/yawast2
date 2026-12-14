---
layout: doc
title: "Uploaded Archives Expanded Without a Size Limit"
permalink: /rules/http.upload.decompression-bomb/
section: reference
rule: http.upload.decompression-bomb
description: "The site extracted an uploaded archive of about 256 KB to its full 256 MiB (yawast's held only zeros): it doesn't check what an archive will expand to before extracting it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.decompression-bomb</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/409.html">CWE-409</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/400.html">CWE-400</a></p>

## What it means

The site extracted an uploaded archive of about 256 KB to its full 256 MiB (yawast's held only zeros): it doesn't check what an archive will expand to before extracting it. A few such archives fill the disk or memory, and a nested one (a classic zip bomb) expands to petabytes: a denial of service anyone who can upload can cause. OWASP ASVS asks for a maximum uncompressed size and file count, checked before extraction (V5.2.3). Found by http.upload-abuse, at --level dangerous.

## How to fix it

Before extracting, add up the entries' declared sizes and count them, and refuse archives over your limits; enforce the same limits while extracting (declared sizes can lie), and extract on a worker with a disk and memory quota.

## How yawast finds it

The [`http.upload-abuse`](/checks/#http.upload-abuse) check (Hostile uploads (zip slip, symlinks, bombs, floods, size)): At --level dangerous, for test systems: uploads a ZIP with ../ entries (zip slip), one with a symlink to /etc/passwd, a decompression bomb, a 30,000x30,000-pixel PNG, and a 64 MiB file through each upload form, and reports what the site extracts, follows, or stores. It runs at the  level.

## References

- [OWASP ASVS 5.0 - V5.2.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x14-V5-File-Handling.md)
- [CWE-409](https://cwe.mitre.org/data/definitions/409.html)
- [CWE-400](https://cwe.mitre.org/data/definitions/400.html)

## Related findings

- [Symbolic Links Followed in Archive Uploads](/rules/http.upload.archive-symlink/) (`http.upload.archive-symlink`)
- [Image Uploads Without a Pixel Limit](/rules/http.upload.pixel-flood/) (`http.upload.pixel-flood`)
- [Large Uploads Accepted](/rules/http.upload.size-unlimited/) (`http.upload.size-unlimited`)
- [Zip Slip in Archive Uploads](/rules/http.upload.zip-slip/) (`http.upload.zip-slip`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
