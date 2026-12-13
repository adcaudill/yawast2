---
layout: doc
title: "Remote File Inclusion"
permalink: /rules/inject.rfi/
section: reference
rule: inject.rfi
description: "A page includes the file its parameter names, and runs it, and takes a URL for it: given a data: URL holding PHP that reverses a random string, it showed the result."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.rfi</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/98.html">CWE-98</a></p>

## What it means

A page includes the file its parameter names, and runs it, and takes a URL for it: given a data: URL holding PHP that reverses a random string, it showed the result. Anyone can give it a URL to code of their own (on their server, or in the URL itself) and run it on the server, as the web application, with everything it can reach.

## How to fix it

Never pass input to include or require: map it to one of a fixed set of files (an allow-list of names). Turn allow_url_include off (PHP's default), and keep allow_url_fopen off where nothing needs it.

## How yawast finds it

The [`inject.rfi`](/checks/#inject.rfi) check (Remote file inclusion): Sends inputs that hold a file or a path a data: URL holding PHP code that reverses a random string, and reports one whose response shows the result: the page included the URL and ran it. It runs at the safe level.

## References

- [OWASP - Testing for Remote File Inclusion](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.2-Testing_for_Remote_File_Inclusion)
- [CWE-98 - PHP Remote File Inclusion](https://cwe.mitre.org/data/definitions/98.html)
- [CWE-98](https://cwe.mitre.org/data/definitions/98.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
