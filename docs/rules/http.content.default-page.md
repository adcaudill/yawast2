---
layout: doc
title: "Server Default Page"
permalink: /rules/http.content.default-page/
section: reference
rule: http.content.default-page
description: "A page is the default page a web or application server shows before anything is deployed (nginx's \"Welcome to nginx!\", Apache's \"It works!\", IIS's start page, Tomcat's): the server is running with its out-of-the-box configuration somewhere it answers, which usually means samples, status pages, and defaults nobody reviewed, and tells attackers what it is."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.default-page</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1188.html">CWE-1188</a></p>

## What it means

A page is the default page a web or application server shows before anything is deployed (nginx's "Welcome to nginx!", Apache's "It works!", IIS's start page, Tomcat's): the server is running with its out-of-the-box configuration somewhere it answers, which usually means samples, status pages, and defaults nobody reviewed, and tells attackers what it is. OWASP ASVS asks that production run only what the application needs (V15.2.3).

## How to fix it

Replace or remove the default page and the server's other sample content, or close the host or port if nothing should be served there.

## How yawast finds it

The [`http.content`](/checks/#http.content) check (Page content): Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts without Subresource Integrity, private IP addresses in responses, pages whose referrer policy sends their full URL, query string included, to other sites, payment card numbers in pages, and password fields that show what's typed, and Flash, Silverlight, Java applets, or ActiveX controls in pages. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V15.2.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- [CWE-1188](https://cwe.mitre.org/data/definitions/1188.html)

## Related findings

- [Payment Card Numbers in a Page](/rules/http.content.card-number/) (`http.content.card-number`)
- [Form Submits Over HTTP](/rules/http.content.insecure-form/) (`http.content.insecure-form`)
- [Links to the Site Over Plain HTTP](/rules/http.content.insecure-link/) (`http.content.insecure-link`)
- [Internal IP Address Disclosed](/rules/http.content.internal-ip/) (`http.content.internal-ip`)
- [Mixed Content](/rules/http.content.mixed-content/) (`http.content.mixed-content`)
- [Obsolete Browser Plug-in Content](/rules/http.content.obsolete-plugin/) (`http.content.obsolete-plugin`)
- [Password Field Shows the Password](/rules/http.content.password-shown/) (`http.content.password-shown`)
- [Full URL Sent to Other Sites](/rules/http.content.referer-leak/) (`http.content.referer-leak`)
- [Secret Fields in an API Response](/rules/http.content.secret-field/) (`http.content.secret-field`)
- [Cross-Origin Script Without Subresource Integrity](/rules/http.content.sri-missing/) (`http.content.sri-missing`)
- [State-Changing Form Sent With GET](/rules/http.csrf.get-state-change/) (`http.csrf.get-state-change`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
