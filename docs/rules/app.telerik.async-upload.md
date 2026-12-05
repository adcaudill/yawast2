---
layout: doc
title: "Telerik RadAsyncUpload Handler Enabled"
permalink: /rules/app.telerik.async-upload/
section: reference
rule: app.telerik.async-upload
description: "The Telerik UI for ASP.NET AJAX RadAsyncUpload handler responds."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.telerik.async-upload</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/502.html">CWE-502</a></p>

## What it means

The Telerik UI for ASP.NET AJAX RadAsyncUpload handler responds. Versions before 2020.1.114 (and older ones with default encryption keys) allow remote code execution through it (CVE-2019-18935, CVE-2017-11317, CVE-2017-11357).

## How to fix it

Update Telerik UI for ASP.NET AJAX, set unique encryption keys, and disable the handler if the application does not use RadAsyncUpload.

## How yawast finds it

The [`apps.telerik`](/checks/#apps.telerik) check (Telerik UI for ASP.NET AJAX): On sites loading Telerik.Web.UI.WebResource.axd, checks whether the RadAsyncUpload handler is enabled. It runs at the safe level.

## References

- [Telerik - RadAsyncUpload security](https://docs.telerik.com/devtools/aspnet-ajax/controls/asyncupload/security)
- [CWE-502](https://cwe.mitre.org/data/definitions/502.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
