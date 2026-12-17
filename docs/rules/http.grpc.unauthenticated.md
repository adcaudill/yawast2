---
layout: doc
title: "gRPC Methods That Skip Authentication"
permalink: /rules/http.grpc.unauthenticated/
section: reference
rule: http.grpc.unauthenticated
description: "Called without any credentials, some of a gRPC server's methods refused (UNAUTHENTICATED or PERMISSION_DENIED) while others answered: their handlers ran."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.grpc.unauthenticated</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a></p>

## What it means

Called without any credentials, some of a gRPC server's methods refused (UNAUTHENTICATED or PERMISSION_DENIED) while others answered: their handlers ran. The server does check credentials, but not on these. A common cause is an interceptor that checks only unary calls, leaving streaming methods open, or a list of methods to protect that a new one was never added to. yawast calls only read-only methods this way (and, at the intrusive level, writes with an empty message); destructive methods never.

## How to fix it

Authenticate in one place that covers every method: both a unary and a stream interceptor (grpc.UnaryInterceptor and grpc.StreamInterceptor in grpc-go), denying by default, with any public methods listed as exceptions.

## How yawast finds it

The [`http.grpc`](/checks/#http.grpc) check (gRPC services): Finds gRPC services (native over HTTP/2, cleartext or TLS, and gRPC-Web) at --grpc, the target, and those the site's pages call, and tests each: server reflection, cleartext transport, admin services (channelz, CSDS), methods that answer without credentials (streaming ones too) or with a made-up token, error details, gRPC-Web CORS, methods exposed as JSON by a transcoding gateway (and around authentication), and, when intrusive, raised message-size limits and decompression without one; makes the string fields of its methods (from reflection, --grpc-proto, or the app's own calls, without a schema) injection points. It runs at the safe level.

## References

- [OWASP gRPC Security Cheat Sheet (Authentication)](https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)

## Related findings

- [gRPC Admin Services Exposed](/rules/http.grpc.admin-exposed/) (`http.grpc.admin-exposed`)
- [gRPC Decompresses Messages Past Its Limit](/rules/http.grpc.decompression-unlimited/) (`http.grpc.decompression-unlimited`)
- [gRPC Errors Give Away Internal Details](/rules/http.grpc.error-details/) (`http.grpc.error-details`)
- [gRPC Method Accepts a Made-up Token](/rules/http.grpc.fake-token-accepted/) (`http.grpc.fake-token-accepted`)
- [gRPC Authentication Bypassed Through a JSON Gateway](/rules/http.grpc.gateway-auth-bypass/) (`http.grpc.gateway-auth-bypass`)
- [gRPC Methods Exposed as JSON by a Gateway](/rules/http.grpc.gateway-exposed/) (`http.grpc.gateway-exposed`)
- [gRPC Message Size Limit Raised](/rules/http.grpc.message-size-raised/) (`http.grpc.message-size-raised`)
- [gRPC Served Without TLS](/rules/http.grpc.plaintext/) (`http.grpc.plaintext`)
- [gRPC Server Reflection Enabled](/rules/http.grpc.reflection/) (`http.grpc.reflection`)
- [gRPC Service Answers Without Credentials](/rules/http.grpc.unauthenticated-service/) (`http.grpc.unauthenticated-service`)
- [gRPC-Web Service Allows Any Origin](/rules/http.grpc.web-cors/) (`http.grpc.web-cors`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
