---
layout: doc
title: "Blind Cross-Site Scripting"
permalink: /rules/inject.xss.blind/
section: reference
rule: inject.xss.blind
description: "Input the application stores is shown, on a page the scan didn't see (a support queue, a moderation page, a log viewer, or another application that reads the same data), without encoding suitable for where it lands: a script submitted through it ran in the browser of whoever opened that page."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.xss.blind</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a></p>

## What it means

Input the application stores is shown, on a page the scan didn't see (a support queue, a moderation page, a log viewer, or another application that reads the same data), without encoding suitable for where it lands: a script submitted through it ran in the browser of whoever opened that page. They're usually staff, so an attacker's script would act with an administrator's or agent's access. The evidence names the input (stored_by), the page the script ran on (ran_on, without its query string), and the request its browser made. yawast's script asks for an image on the out-of-band server and does nothing else; the request holds a product the script worked out, so a program that only fetches addresses it finds in text isn't reported. Records made while testing stay on the site, listed in the check's notes; edited ones are put back at the end of the scan.

## How to fix it

Encode stored data for the context it's written into on the page named in ran_on, and on every other internal page that shows it: back-office tools and log viewers need the same output encoding as public pages. Use a templating system that encodes by default, and a vetted HTML sanitizer where formatting is allowed. A restrictive Content-Security-Policy on internal applications limits what injected markup can run.

## How yawast finds it

The [`inject.xss.blind`](/checks/#inject.xss.blind) check (Blind cross-site scripting): With --oob: submits, through each form, query, and JSON body that may store something, and in the headers applications log, a script that asks for an image on the out-of-band server and names the page it runs on (without its query), so stored XSS on a page the scan can't open (a support queue, a log viewer) is reported when someone opens it. Nothing else is read or loaded. Edited records are put back at the end of the scan; new ones stay, and are listed. It runs at the  level.

## References

- [OWASP - Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP WSTG - Testing for Stored Cross Site Scripting](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/02-Testing_for_Stored_Cross_Site_Scripting)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
