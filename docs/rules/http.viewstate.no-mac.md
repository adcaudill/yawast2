---
layout: doc
title: "ASP.NET ViewState Without a MAC"
permalink: /rules/http.viewstate.no-mac/
section: reference
rule: http.viewstate.no-mac
description: "The page's __VIEWSTATE carries no MAC (EnableViewStateMac is off), so the server deserializes whatever ViewState a client sends back."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.viewstate.no-mac</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/502.html">CWE-502</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/642.html">CWE-642</a></p>

## What it means

The page's __VIEWSTATE carries no MAC (EnableViewStateMac is off), so the server deserializes whatever ViewState a client sends back. A crafted ViewState (ysoserial.net's gadgets) runs code on the server. .NET Framework 4.5.2 and later refuse to turn the MAC off unless a registry setting (AspNetEnforceViewStateMac) allows it. yawast read the ViewState as served: its serialized state ends where a MAC would begin.

## How to fix it

Turn the MAC back on (remove enableViewStateMac="false" and the AspNetEnforceViewStateMac registry override), update the .NET Framework, and keep the machine key secret and unique to the site; encrypt the ViewState too (viewStateEncryptionMode="Always") if it holds anything private.

## How yawast finds it

The [`http.viewstate`](/checks/#http.viewstate) check (ViewState without a MAC or with a known key, and unencrypted JSF state): Decodes the ASP.NET __VIEWSTATE and JSF ViewState in pages' forms and reports state a client could forge: ASP.NET's without a MAC, or with a MAC made with a machineKey known to be used (verified offline), and JSF's client-side state as a plain Java serialized object. It runs at the passive level.

## References

- [Microsoft - Farewell, EnableViewStateMac!](https://devblogs.microsoft.com/dotnet/farewell-enableviewstatemac/)
- [CWE-502](https://cwe.mitre.org/data/definitions/502.html)
- [CWE-642](https://cwe.mitre.org/data/definitions/642.html)

## Related findings

- [JSF Client-Side State Neither Encrypted Nor Signed](/rules/http.viewstate.jsf-unencrypted/) (`http.viewstate.jsf-unencrypted`)
- [ASP.NET ViewState Signed With a Known machineKey](/rules/http.viewstate.known-key/) (`http.viewstate.known-key`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
