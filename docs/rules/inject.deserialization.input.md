---
layout: doc
title: "Serialized Object in Client Input"
permalink: /rules/inject.deserialization.input/
section: reference
rule: inject.deserialization.input
description: "A cookie or parameter holds a serialized object (the evidence names the format and its encoding), which the server is likely to deserialize when the client sends it back."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.deserialization.input</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/502.html">CWE-502</a></p>

## What it means

A cookie or parameter holds a serialized object (the evidence names the format and its encoding), which the server is likely to deserialize when the client sends it back. If it does without checking it, a crafted object can run code on the server; yawast couldn't show whether it does (the page didn't show the object's contents or errors).

## How to fix it

Keep the object on the server and send an ID, or send plain data (JSON without types) and validate it; if it must make a round trip, sign it (an HMAC with a server-side key) and verify the signature before deserializing.

## How yawast finds it

The [`inject.deserialization`](/checks/#inject.deserialization) check (Insecure deserialization): Finds serialized objects (Java, .NET, pickle, PHP, Ruby, typed JSON, YAML) in cookies and parameters, and confirms the server deserializes client changes: a changed string shown back, harmless code run as the object loads, a client-named type looked up, or (intrusive) a delay. It runs at the safe level.

## References

- [CWE-502](https://cwe.mitre.org/data/definitions/502.html)

## Related findings

- [Insecure Deserialization](/rules/inject.deserialization/) (`inject.deserialization`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
