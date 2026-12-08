---
layout: doc
title: "Insecure Deserialization"
permalink: /rules/inject.deserialization/
section: reference
rule: inject.deserialization
description: "The server deserializes an object the client sends (Java serialization, .NET BinaryFormatter, JSON with types (Jackson, Json.NET, fastjson), XStream XML, Python pickle, PHP unserialize, Ruby Marshal, node-serialize, YAML) without checking it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.deserialization</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/502.html">CWE-502</a></p>

## What it means

The server deserializes an object the client sends (Java serialization, .NET BinaryFormatter, JSON with types (Jackson, Json.NET, fastjson), XStream XML, Python pickle, PHP unserialize, Ruby Marshal, node-serialize, YAML) without checking it. A crafted object runs code on the server: pickle, node-serialize, and YAML by design, the others through gadget chains in the libraries the application loads (ysoserial, ysoserial.net, phpggc). yawast showed it harmlessly: a string it changed in the object was shown back, a harmless call ran as the object loaded, the server looked up or created a type yawast named, an Apache Shiro rememberMe encrypted with a published key was accepted, or a pickled sleep delayed the response. The evidence names the technique.

## How to fix it

Don't deserialize client input with a general-purpose serializer. Send data as plain JSON (or another format without types) and validate it; where an object must make a round trip through the client, sign it (an HMAC with a server-side key) and verify the signature before deserializing, or keep it on the server and send an ID. Where a serializer must stay, restrict the types it may create (an allowlist: Java's ObjectInputFilter, Json.NET's SerializationBinder, PHP's allowed_classes). Turn off Jackson's default typing and fastjson's autoType (and upgrade fastjson past 1.2.47, or to fastjson2); give Apache Shiro a random rememberMe key of its own (and upgrade past 1.2.4).

## How yawast finds it

The [`inject.deserialization`](/checks/#inject.deserialization) check (Insecure deserialization): Finds serialized objects (Java, .NET, pickle, PHP, Ruby, typed JSON, YAML) in cookies and parameters, and confirms the server deserializes client changes: a changed string shown back, harmless code run as the object loads, a client-named type looked up, or (intrusive) a delay. It runs at the safe level.

## References

- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [CWE-502](https://cwe.mitre.org/data/definitions/502.html)

## Related findings

- [Serialized Object in Client Input](/rules/inject.deserialization.input/) (`inject.deserialization.input`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
