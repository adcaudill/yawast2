---
layout: doc
title: "gRPC Server Reflection Enabled"
permalink: /rules/http.grpc.reflection/
section: reference
rule: http.grpc.reflection
description: "A gRPC server answers its reflection service, which hands any client the complete schema of every service it carries: each method, message, and field, including internal and administrative ones its own clients never call."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.grpc.reflection</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

A gRPC server answers its reflection service, which hands any client the complete schema of every service it carries: each method, message, and field, including internal and administrative ones its own clients never call. It's a map for finding unprotected methods and injection points. The evidence lists the services, and whether reflection answered without credentials.

## How to fix it

Turn reflection off in production (don't call reflection.Register in grpc-go, or its equivalent), or serve it only on an internal listener or behind authentication; publish the schema to the clients that need it instead.

## How yawast finds it

The [`http.grpc`](/checks/#http.grpc) check (gRPC services): Finds gRPC services (native over HTTP/2, cleartext or TLS, and gRPC-Web) at --grpc, the target, and those the site's pages call, and tests each: server reflection, cleartext transport, admin services (channelz, CSDS), methods that answer without credentials (streaming ones too) or with a made-up token, error details, gRPC-Web CORS, methods exposed as JSON by a transcoding gateway (and around authentication), and, when intrusive, raised message-size limits and decompression without one; makes the string fields of its methods (from reflection, --grpc-proto, or the app's own calls, without a schema) injection points. It runs at the safe level.

## References

- [OWASP gRPC Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html)
- [gRPC - Server Reflection](https://grpc.io/docs/guides/reflection/)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [gRPC Admin Services Exposed](/rules/http.grpc.admin-exposed/) (`http.grpc.admin-exposed`)
- [gRPC Decompresses Messages Past Its Limit](/rules/http.grpc.decompression-unlimited/) (`http.grpc.decompression-unlimited`)
- [gRPC Errors Give Away Internal Details](/rules/http.grpc.error-details/) (`http.grpc.error-details`)
- [gRPC Method Accepts a Made-up Token](/rules/http.grpc.fake-token-accepted/) (`http.grpc.fake-token-accepted`)
- [gRPC Authentication Bypassed Through a JSON Gateway](/rules/http.grpc.gateway-auth-bypass/) (`http.grpc.gateway-auth-bypass`)
- [gRPC Methods Exposed as JSON by a Gateway](/rules/http.grpc.gateway-exposed/) (`http.grpc.gateway-exposed`)
- [gRPC Message Size Limit Raised](/rules/http.grpc.message-size-raised/) (`http.grpc.message-size-raised`)
- [gRPC Served Without TLS](/rules/http.grpc.plaintext/) (`http.grpc.plaintext`)
- [gRPC Methods That Skip Authentication](/rules/http.grpc.unauthenticated/) (`http.grpc.unauthenticated`)
- [gRPC Service Answers Without Credentials](/rules/http.grpc.unauthenticated-service/) (`http.grpc.unauthenticated-service`)
- [gRPC-Web Service Allows Any Origin](/rules/http.grpc.web-cors/) (`http.grpc.web-cors`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
