---
layout: doc
title: "ASP.NET ViewState Signed With a Known machineKey"
permalink: /rules/http.viewstate.known-key/
section: reference
rule: http.viewstate.known-key
description: "The page's __VIEWSTATE carries a MAC made with an ASP.NET machineKey known to be used: one published in documentation or a product's shipped configuration (the evidence names it, and which mode verified it: legacy, or 4.5's per-page derived key)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.viewstate.known-key</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/321.html">CWE-321</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/502.html">CWE-502</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/798.html">CWE-798</a></p>

## What it means

The page's __VIEWSTATE carries a MAC made with an ASP.NET machineKey known to be used: one published in documentation or a product's shipped configuration (the evidence names it, and which mode verified it: legacy, or 4.5's per-page derived key). The server deserializes the ViewState it gets back after checking that MAC, so anyone with the key can forge one that runs code on the server through a gadget chain (ysoserial.net's TypeConfuseDelegate, for example): Microsoft reported attackers using some 3,000 publicly disclosed keys this way in 2025, and Sitecore's sample key (CVE-2025-53690) the same year. yawast verified the MAC offline; it sent nothing forged.

## How to fix it

Generate new keys (IIS Manager's Machine Key feature, or a script), unique to the site and kept out of source control and published configuration, and rotate them across every server in the farm; treat the server as compromised if the page was reachable, and investigate it. Encrypt the ViewState too (viewStateEncryptionMode Always), and keep .NET Framework updated.

## How yawast finds it

The [`http.viewstate`](/checks/#http.viewstate) check (ViewState without a MAC or with a known key, and unencrypted JSF state): Decodes the ASP.NET __VIEWSTATE and JSF ViewState in pages' forms and reports state a client could forge: ASP.NET's without a MAC, or with a MAC made with a machineKey known to be used (verified offline), and JSF's client-side state as a plain Java serialized object. It runs at the passive level.

## References

- [Microsoft - Code injection attacks using publicly disclosed ASP.NET machine keys](https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/)
- [Mandiant - ViewState deserialization zero-day in Sitecore (CVE-2025-53690)](https://cloud.google.com/blog/topics/threat-intelligence/viewstate-deserialization-zero-day-vulnerability)
- [CWE-321](https://cwe.mitre.org/data/definitions/321.html)
- [CWE-502](https://cwe.mitre.org/data/definitions/502.html)
- [CWE-798](https://cwe.mitre.org/data/definitions/798.html)

## Related findings

- [JSF Client-Side State Neither Encrypted Nor Signed](/rules/http.viewstate.jsf-unencrypted/) (`http.viewstate.jsf-unencrypted`)
- [ASP.NET ViewState Without a MAC](/rules/http.viewstate.no-mac/) (`http.viewstate.no-mac`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
