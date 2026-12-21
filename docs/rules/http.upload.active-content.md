---
layout: doc
title: "Uploaded HTML or SVG Served From the Site"
permalink: /rules/http.upload.active-content/
section: reference
rule: http.upload.active-content
description: "An upload form stores HTML or SVG files and the site serves them inline, as HTML or SVG, from its own origin."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.active-content</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/434.html">CWE-434</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a></p>

## What it means

An upload form stores HTML or SVG files and the site serves them inline, as HTML or SVG, from its own origin. A file an attacker uploads with script in it runs in the site's origin for anyone who opens its link: stored cross-site scripting, with the site's cookies and pages within reach. yawast's files held only a marker, no script.

## How to fix it

Accept only the types the feature needs, by an allowlist of extensions and a check of the content. Serve uploads from a separate domain, or with Content-Disposition: attachment and X-Content-Type-Options: nosniff, and a restrictive Content-Security-Policy.

## How yawast finds it

The [`http.upload`](/checks/#http.upload) check (Unrestricted file upload): Uploads an image holding a random marker through each upload form, finds where the site serves it, then HTML, SVG, and server pages (PHP, JSP, ASP.NET, SSI) under the extensions and content types filters miss, whose only server-side content is a comment: one that is stripped proves the server ran the file; and a PNG whose profile text names /etc/passwd, looked for in the processed copy (ImageMagick's CVE-2022-44268); and images whose processing runs sleep (ImageTragick, Ghostscript's sandbox escapes), timed. It runs at the intrusive level.

## References

- [CWE-434](https://cwe.mitre.org/data/definitions/434.html)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

## Related findings

- [Anonymous File Upload Served by the Site](/rules/http.upload.anonymous/) (`http.upload.anonymous`)
- [File Upload Runs Server Code](/rules/http.upload.executed/) (`http.upload.executed`)
- [Uploaded Image Runs a Command in the Image Processor](/rules/http.upload.image-command/) (`http.upload.image-command`)
- [Uploaded Image Makes the Server Fetch a URL (ImageMagick CVE-2016-3718)](/rules/http.upload.image-fetch/) (`http.upload.image-fetch`)
- [Uploaded Image Reads Server Files (ImageMagick CVE-2022-44268)](/rules/http.upload.image-file-read/) (`http.upload.image-file-read`)
- [Uploaded Image Metadata Kept](/rules/http.upload.metadata-kept/) (`http.upload.metadata-kept`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
