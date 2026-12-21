---
layout: doc
title: "Uploaded Image Metadata Kept"
permalink: /rules/http.upload.metadata-kept/
section: reference
rule: http.upload.metadata-kept
description: "An upload form stored a JPEG and served it back with its EXIF metadata intact (yawast's held a marker)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.metadata-kept</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/359.html">CWE-359</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/212.html">CWE-212</a></p>

## What it means

An upload form stored a JPEG and served it back with its EXIF metadata intact (yawast's held a marker). Photos people upload carry, in their metadata, where and when they were taken (GPS coordinates), the device and its serial number, and sometimes the author's name: anyone who can see the file can read them. OWASP ASVS asks for such metadata to be removed from user-submitted files unless the user consents to keeping it (V14.2.8).

## How to fix it

Strip metadata from uploaded images when storing them (re-encode the image, or remove EXIF, XMP, and IPTC segments with a library such as exiftool or the image processing library already in use), or ask the user before keeping it.

## How yawast finds it

The [`http.upload`](/checks/#http.upload) check (Unrestricted file upload): Uploads an image holding a random marker through each upload form, finds where the site serves it, then HTML, SVG, and server pages (PHP, JSP, ASP.NET, SSI) under the extensions and content types filters miss, whose only server-side content is a comment: one that is stripped proves the server ran the file; and a PNG whose profile text names /etc/passwd, looked for in the processed copy (ImageMagick's CVE-2022-44268); and images whose processing runs sleep (ImageTragick, Ghostscript's sandbox escapes), timed. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V14.2.8](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)
- [CWE-359](https://cwe.mitre.org/data/definitions/359.html)
- [CWE-212](https://cwe.mitre.org/data/definitions/212.html)

## Related findings

- [Uploaded HTML or SVG Served From the Site](/rules/http.upload.active-content/) (`http.upload.active-content`)
- [Anonymous File Upload Served by the Site](/rules/http.upload.anonymous/) (`http.upload.anonymous`)
- [File Upload Runs Server Code](/rules/http.upload.executed/) (`http.upload.executed`)
- [Uploaded Image Runs a Command in the Image Processor](/rules/http.upload.image-command/) (`http.upload.image-command`)
- [Uploaded Image Makes the Server Fetch a URL (ImageMagick CVE-2016-3718)](/rules/http.upload.image-fetch/) (`http.upload.image-fetch`)
- [Uploaded Image Reads Server Files (ImageMagick CVE-2022-44268)](/rules/http.upload.image-file-read/) (`http.upload.image-file-read`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
