---
layout: doc
title: "Anonymous File Upload Served by the Site"
permalink: /rules/http.upload.anonymous/
section: reference
rule: http.upload.anonymous
description: "An upload form accepts files without signing in, and the site serves what it stores."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.anonymous</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/434.html">CWE-434</a></p>

## What it means

An upload form accepts files without signing in, and the site serves what it stores. Anyone can host files on the site's domain: malware, phishing pages, or content the site's owner will be held to. yawast uploaded a small image holding a random marker and fetched it back.

## How to fix it

Require an account to upload, or keep anonymous uploads private until someone reviews them; limit their types and sizes.

## How yawast finds it

The [`http.upload`](/checks/#http.upload) check (Unrestricted file upload): Uploads an image holding a random marker through each upload form, finds where the site serves it, then HTML, SVG, and server pages (PHP, JSP, ASP.NET, SSI) under the extensions and content types filters miss, whose only server-side content is a comment: one that is stripped proves the server ran the file; and a PNG whose profile text names /etc/passwd, looked for in the processed copy (ImageMagick's CVE-2022-44268); and images whose processing runs sleep (ImageTragick, Ghostscript's sandbox escapes), timed. It runs at the intrusive level.

## References

- [CWE-434](https://cwe.mitre.org/data/definitions/434.html)

## Related findings

- [Uploaded HTML or SVG Served From the Site](/rules/http.upload.active-content/) (`http.upload.active-content`)
- [File Upload Runs Server Code](/rules/http.upload.executed/) (`http.upload.executed`)
- [Uploaded Image Runs a Command in the Image Processor](/rules/http.upload.image-command/) (`http.upload.image-command`)
- [Uploaded Image Makes the Server Fetch a URL (ImageMagick CVE-2016-3718)](/rules/http.upload.image-fetch/) (`http.upload.image-fetch`)
- [Uploaded Image Reads Server Files (ImageMagick CVE-2022-44268)](/rules/http.upload.image-file-read/) (`http.upload.image-file-read`)
- [Uploaded Image Metadata Kept](/rules/http.upload.metadata-kept/) (`http.upload.metadata-kept`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
