---
layout: doc
title: "Uploaded Image Runs a Command in the Image Processor"
permalink: /rules/http.upload.image-command/
section: reference
rule: http.upload.image-command
description: "The site hands uploaded images to a processor that runs a command written in the image: yawast's upload, named .png, held the public proof of the CVE the finding names with its command changed to sleep, and the answer was delayed as asked."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.image-command</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/78.html">CWE-78</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/94.html">CWE-94</a></p>

## What it means

The site hands uploaded images to a processor that runs a command written in the image: yawast's upload, named .png, held the public proof of the CVE the finding names with its command changed to sleep, and the answer was delayed as asked. ImageMagick reads an MVG whose fill URL breaks out of its delegate's command line (ImageTragick, CVE-2016-3714), and image processors (ImageMagick, GraphicsMagick, Pillow) pass a file starting %!PS to Ghostscript, whose sandbox the document leaves (CVE-2018-16509, CVE-2018-19475, CVE-2019-6116). Anyone who can upload an image runs commands on the server.

## How to fix it

Update the processor the finding names (ImageMagick 6.9.3-10 or 7.0.1-1 for ImageTragick; Ghostscript 9.24, 9.26 or 9.27; current releases for all), and keep it from reading formats the site doesn't take (ImageMagick's policy.xml can disable the MVG, URL, PS, EPS, PDF and XPS coders).

## How yawast finds it

The [`http.upload`](/checks/#http.upload) check (Unrestricted file upload): Uploads an image holding a random marker through each upload form, finds where the site serves it, then HTML, SVG, and server pages (PHP, JSP, ASP.NET, SSI) under the extensions and content types filters miss, whose only server-side content is a comment: one that is stripped proves the server ran the file; and a PNG whose profile text names /etc/passwd, looked for in the processed copy (ImageMagick's CVE-2022-44268); and images whose processing runs sleep (ImageTragick, Ghostscript's sandbox escapes), timed. It runs at the intrusive level.

## References

- [NVD - CVE-2016-3714](https://nvd.nist.gov/vuln/detail/CVE-2016-3714)
- [NVD - CVE-2018-16509](https://nvd.nist.gov/vuln/detail/CVE-2018-16509)
- [NVD - CVE-2018-19475](https://nvd.nist.gov/vuln/detail/CVE-2018-19475)
- [NVD - CVE-2019-6116](https://nvd.nist.gov/vuln/detail/CVE-2019-6116)
- [CWE-78](https://cwe.mitre.org/data/definitions/78.html)
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)

## Related findings

- [Uploaded HTML or SVG Served From the Site](/rules/http.upload.active-content/) (`http.upload.active-content`)
- [Anonymous File Upload Served by the Site](/rules/http.upload.anonymous/) (`http.upload.anonymous`)
- [File Upload Runs Server Code](/rules/http.upload.executed/) (`http.upload.executed`)
- [Uploaded Image Makes the Server Fetch a URL (ImageMagick CVE-2016-3718)](/rules/http.upload.image-fetch/) (`http.upload.image-fetch`)
- [Uploaded Image Reads Server Files (ImageMagick CVE-2022-44268)](/rules/http.upload.image-file-read/) (`http.upload.image-file-read`)
- [Uploaded Image Metadata Kept](/rules/http.upload.metadata-kept/) (`http.upload.metadata-kept`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
