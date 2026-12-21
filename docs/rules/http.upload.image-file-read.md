---
layout: doc
title: "Uploaded Image Reads Server Files (ImageMagick CVE-2022-44268)"
permalink: /rules/http.upload.image-file-read/
section: reference
rule: http.upload.image-file-read
description: "The site processes uploaded images with a tool that reads a file the image names: yawast uploaded a PNG whose \"profile\" text chunk named /etc/passwd, and the copy the site made held the file's bytes (as hex) in its own text."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.image-file-read</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/22.html">CWE-22</a></p>

## What it means

The site processes uploaded images with a tool that reads a file the image names: yawast uploaded a PNG whose "profile" text chunk named /etc/passwd, and the copy the site made held the file's bytes (as hex) in its own text. ImageMagick 7.1.0-49 through at least 7.1.0-51 does this (CVE-2022-44268): anyone reads any file the processor can, its configuration and keys among them, by uploading an image and downloading the result.

## How to fix it

Update ImageMagick to 7.1.1 or later (7.1.0-51 still has it), and strip text chunks before processing (convert -strip, or a policy that disables the PNG coder's profile handling).

## How yawast finds it

The [`http.upload`](/checks/#http.upload) check (Unrestricted file upload): Uploads an image holding a random marker through each upload form, finds where the site serves it, then HTML, SVG, and server pages (PHP, JSP, ASP.NET, SSI) under the extensions and content types filters miss, whose only server-side content is a comment: one that is stripped proves the server ran the file; and a PNG whose profile text names /etc/passwd, looked for in the processed copy (ImageMagick's CVE-2022-44268); and images whose processing runs sleep (ImageTragick, Ghostscript's sandbox escapes), timed. It runs at the intrusive level.

## References

- [NVD - CVE-2022-44268](https://nvd.nist.gov/vuln/detail/CVE-2022-44268)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-22](https://cwe.mitre.org/data/definitions/22.html)

## Related findings

- [Uploaded HTML or SVG Served From the Site](/rules/http.upload.active-content/) (`http.upload.active-content`)
- [Anonymous File Upload Served by the Site](/rules/http.upload.anonymous/) (`http.upload.anonymous`)
- [File Upload Runs Server Code](/rules/http.upload.executed/) (`http.upload.executed`)
- [Uploaded Image Runs a Command in the Image Processor](/rules/http.upload.image-command/) (`http.upload.image-command`)
- [Uploaded Image Makes the Server Fetch a URL (ImageMagick CVE-2016-3718)](/rules/http.upload.image-fetch/) (`http.upload.image-fetch`)
- [Uploaded Image Metadata Kept](/rules/http.upload.metadata-kept/) (`http.upload.metadata-kept`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
