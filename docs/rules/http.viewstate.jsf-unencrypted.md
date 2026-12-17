---
layout: doc
title: "JSF Client-Side State Neither Encrypted Nor Signed"
permalink: /rules/http.viewstate.jsf-unencrypted/
section: reference
rule: http.viewstate.jsf-unencrypted
description: "The page's JSF ViewState is the view's state as a plain Java serialized object (client-side state saving without encryption: MyFaces with USE_ENCRYPTION off, or Mojarra before 2.2 without ClientStateSavingPassword)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.viewstate.jsf-unencrypted</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/502.html">CWE-502</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/642.html">CWE-642</a></p>

## What it means

The page's JSF ViewState is the view's state as a plain Java serialized object (client-side state saving without encryption: MyFaces with USE_ENCRYPTION off, or Mojarra before 2.2 without ClientStateSavingPassword). The server deserializes whatever state a client sends back, and a crafted one (a gadget chain from a library on the classpath) runs code on the server. yawast decoded the ViewState as served.

## How to fix it

Save state on the server (javax.faces.STATE_SAVING_METHOD server, the default), or encrypt and sign client-side state: MyFaces' USE_ENCRYPTION (the default) with a secret set (org.apache.myfaces.SECRET), Mojarra 2.2 or later, or Mojarra's ClientStateSavingPassword on older releases.

## How yawast finds it

The [`http.viewstate`](/checks/#http.viewstate) check (ViewState without a MAC or with a known key, and unencrypted JSF state): Decodes the ASP.NET __VIEWSTATE and JSF ViewState in pages' forms and reports state a client could forge: ASP.NET's without a MAC, or with a MAC made with a machineKey known to be used (verified offline), and JSF's client-side state as a plain Java serialized object. It runs at the passive level.

## References

- [CWE-502](https://cwe.mitre.org/data/definitions/502.html)
- [CWE-642](https://cwe.mitre.org/data/definitions/642.html)

## Related findings

- [ASP.NET ViewState Signed With a Known machineKey](/rules/http.viewstate.known-key/) (`http.viewstate.known-key`)
- [ASP.NET ViewState Without a MAC](/rules/http.viewstate.no-mac/) (`http.viewstate.no-mac`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
