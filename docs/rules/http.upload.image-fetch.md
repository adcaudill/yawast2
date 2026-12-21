---
layout: doc
title: "Uploaded Image Makes the Server Fetch a URL (ImageMagick CVE-2016-3718)"
permalink: /rules/http.upload.image-fetch/
section: reference
rule: http.upload.image-fetch
description: "The site hands uploaded images to a processor that fetches the URLs an image names: yawast uploaded an MVG (named .png) whose fill URL named its out-of-band host, and the server looked the host up."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.image-fetch</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/918.html">CWE-918</a></p>

## What it means

The site hands uploaded images to a processor that fetches the URLs an image names: yawast uploaded an MVG (named .png) whose fill URL named its out-of-band host, and the server looked the host up. ImageMagick before 6.9.3-10 and 7.0.1-1 does this (CVE-2016-3718). Anyone who can upload an image makes the server request what it can reach: internal services, cloud metadata.

## How to fix it

Update ImageMagick, and disable the URL, MVG and MSL coders in its policy.xml (the site needs none of them to read uploads).

## How yawast finds it

The [`http.upload`](/checks/#http.upload) check (Unrestricted file upload): Uploads an image holding a random marker through each upload form, finds where the site serves it, then HTML, SVG, and server pages (PHP, JSP, ASP.NET, SSI) under the extensions and content types filters miss, whose only server-side content is a comment: one that is stripped proves the server ran the file; and a PNG whose profile text names /etc/passwd, looked for in the processed copy (ImageMagick's CVE-2022-44268); and images whose processing runs sleep (ImageTragick, Ghostscript's sandbox escapes), timed. It runs at the intrusive level.

## References

- [NVD - CVE-2016-3718](https://nvd.nist.gov/vuln/detail/CVE-2016-3718)
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html)

## Related findings

- [Uploaded HTML or SVG Served From the Site](/rules/http.upload.active-content/) (`http.upload.active-content`)
- [Anonymous File Upload Served by the Site](/rules/http.upload.anonymous/) (`http.upload.anonymous`)
- [File Upload Runs Server Code](/rules/http.upload.executed/) (`http.upload.executed`)
- [Uploaded Image Runs a Command in the Image Processor](/rules/http.upload.image-command/) (`http.upload.image-command`)
- [Uploaded Image Reads Server Files (ImageMagick CVE-2022-44268)](/rules/http.upload.image-file-read/) (`http.upload.image-file-read`)
- [Uploaded Image Metadata Kept](/rules/http.upload.metadata-kept/) (`http.upload.metadata-kept`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
