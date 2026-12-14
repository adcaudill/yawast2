---
layout: doc
title: "Image Uploads Without a Pixel Limit"
permalink: /rules/http.upload.pixel-flood/
section: reference
rule: http.upload.pixel-flood
description: "The site stored, and served back, an uploaded PNG of 30,000 x 30,000 pixels that is about a megabyte on the wire."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.pixel-flood</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/400.html">CWE-400</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/770.html">CWE-770</a></p>

## What it means

The site stored, and served back, an uploaded PNG of 30,000 x 30,000 pixels that is about a megabyte on the wire. An image library that decodes it (to make a thumbnail, or check it) allocates gigabytes, so a few uploads exhaust the server's memory (a pixel flood). OWASP ASVS asks that images over a maximum pixel size be refused (V5.2.6). Found by http.upload-abuse, at --level dangerous.

## How to fix it

Read an image's dimensions from its header before decoding it, and refuse any over your limit (width x height); set your image library's own pixel limit (such as ImageMagick's policy, or Pillow's MAX_IMAGE_PIXELS).

## How yawast finds it

The [`http.upload-abuse`](/checks/#http.upload-abuse) check (Hostile uploads (zip slip, symlinks, bombs, floods, size)): At --level dangerous, for test systems: uploads a ZIP with ../ entries (zip slip), one with a symlink to /etc/passwd, a decompression bomb, a 30,000x30,000-pixel PNG, and a 64 MiB file through each upload form, and reports what the site extracts, follows, or stores. It runs at the  level.

## References

- [OWASP ASVS 5.0 - V5.2.6](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x14-V5-File-Handling.md)
- [CWE-400](https://cwe.mitre.org/data/definitions/400.html)
- [CWE-770](https://cwe.mitre.org/data/definitions/770.html)

## Related findings

- [Symbolic Links Followed in Archive Uploads](/rules/http.upload.archive-symlink/) (`http.upload.archive-symlink`)
- [Uploaded Archives Expanded Without a Size Limit](/rules/http.upload.decompression-bomb/) (`http.upload.decompression-bomb`)
- [Large Uploads Accepted](/rules/http.upload.size-unlimited/) (`http.upload.size-unlimited`)
- [Zip Slip in Archive Uploads](/rules/http.upload.zip-slip/) (`http.upload.zip-slip`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
