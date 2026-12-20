---
layout: doc
title: "File Upload Runs Server Code"
permalink: /rules/http.upload.executed/
section: reference
rule: http.upload.executed
description: "An upload form stores a file under a server page's extension (PHP, JSP, ASP.NET, or SSI) where the site serves it, and the server runs it: an attacker uploads a web shell and runs commands on the server."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.upload.executed</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/434.html">CWE-434</a></p>

## What it means

An upload form stores a file under a server page's extension (PHP, JSP, ASP.NET, or SSI) where the site serves it, and the server runs it: an attacker uploads a web shell and runs commands on the server. yawast proved it without running anything: the uploaded page's only server-side content is a comment, and the server stripped it. Filters that check the content type or a file's first bytes (sent as a GIF), a blocklist of extensions (.phtml, .php5, .phar, mixed case), or only the last extension (file.php.gif, which Apache's AddHandler runs) let it through. The test files stay on the server: their URLs are in the evidence and in the check's notes; remove them.

## How to fix it

Store uploads outside the web root, or where the server runs nothing (no PHP, JSP, or SSI handler for that directory), and serve them through code that sets their type. Give stored files names of your own choosing, with an extension from an allowlist; don't trust the submitted type or the file's first bytes.

## How yawast finds it

The [`http.upload`](/checks/#http.upload) check (Unrestricted file upload): Uploads an image holding a random marker through each upload form, finds where the site serves it, then HTML, SVG, and server pages (PHP, JSP, ASP.NET, SSI) under the extensions and content types filters miss, whose only server-side content is a comment: one that is stripped proves the server ran the file; and a PNG whose profile text names /etc/passwd, looked for in the processed copy (ImageMagick's CVE-2022-44268); and images whose processing runs sleep (ImageTragick, Ghostscript's sandbox escapes), timed. It runs at the intrusive level.

## References

- [OWASP - Unrestricted File Upload](https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload)
- [OWASP - File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [CWE-434](https://cwe.mitre.org/data/definitions/434.html)

## Related findings

- [Uploaded HTML or SVG Served From the Site](/rules/http.upload.active-content/) (`http.upload.active-content`)
- [Anonymous File Upload Served by the Site](/rules/http.upload.anonymous/) (`http.upload.anonymous`)
- [Uploaded Image Runs a Command in the Image Processor](/rules/http.upload.image-command/) (`http.upload.image-command`)
- [Uploaded Image Makes the Server Fetch a URL (ImageMagick CVE-2016-3718)](/rules/http.upload.image-fetch/) (`http.upload.image-fetch`)
- [Uploaded Image Reads Server Files (ImageMagick CVE-2022-44268)](/rules/http.upload.image-file-read/) (`http.upload.image-file-read`)
- [Uploaded Image Metadata Kept](/rules/http.upload.metadata-kept/) (`http.upload.metadata-kept`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
