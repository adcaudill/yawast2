---
layout: doc
title: "gRPC Authentication Bypassed Through a JSON Gateway"
permalink: /rules/http.grpc.gateway-auth-bypass/
section: reference
rule: http.grpc.gateway-auth-bypass
description: "A gRPC method refused a call without credentials, but answered the same call made as JSON through the web front end's transcoding gateway, without credentials either."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.grpc.gateway-auth-bypass</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/288.html">CWE-288</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a></p>

## What it means

A gRPC method refused a call without credentials, but answered the same call made as JSON through the web front end's transcoding gateway, without credentials either. The gateway reaches the method without the server's authentication: grpc-gateway's in-process handlers (RegisterXxxHandlerServer) call the implementation directly, skipping every gRPC interceptor, or the gateway connects to the backend with credentials of its own.

## How to fix it

Have the gateway dial the gRPC server (RegisterXxxHandlerFromEndpoint) so interceptors run on every call, forward the caller's credentials as metadata, and authenticate in the gateway too; never give the gateway's own connection more access than its callers.

## How yawast finds it

The [`http.grpc`](/checks/#http.grpc) check (gRPC services): Finds gRPC services (native over HTTP/2, cleartext or TLS, and gRPC-Web) at --grpc, the target, and those the site's pages call, and tests each: server reflection, cleartext transport, admin services (channelz, CSDS), methods that answer without credentials (streaming ones too) or with a made-up token, error details, gRPC-Web CORS, methods exposed as JSON by a transcoding gateway (and around authentication), and, when intrusive, raised message-size limits and decompression without one; makes the string fields of its methods (from reflection, --grpc-proto, or the app's own calls, without a schema) injection points. It runs at the safe level.

## References

- [grpc-gateway - RegisterXxxHandlerServer skips gRPC interceptors](https://grpc-ecosystem.github.io/grpc-gateway/docs/operations/inject_router/)
- [CWE-288](https://cwe.mitre.org/data/definitions/288.html)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)

## Related findings

- [gRPC Admin Services Exposed](/rules/http.grpc.admin-exposed/) (`http.grpc.admin-exposed`)
- [gRPC Decompresses Messages Past Its Limit](/rules/http.grpc.decompression-unlimited/) (`http.grpc.decompression-unlimited`)
- [gRPC Errors Give Away Internal Details](/rules/http.grpc.error-details/) (`http.grpc.error-details`)
- [gRPC Method Accepts a Made-up Token](/rules/http.grpc.fake-token-accepted/) (`http.grpc.fake-token-accepted`)
- [gRPC Methods Exposed as JSON by a Gateway](/rules/http.grpc.gateway-exposed/) (`http.grpc.gateway-exposed`)
- [gRPC Message Size Limit Raised](/rules/http.grpc.message-size-raised/) (`http.grpc.message-size-raised`)
- [gRPC Served Without TLS](/rules/http.grpc.plaintext/) (`http.grpc.plaintext`)
- [gRPC Server Reflection Enabled](/rules/http.grpc.reflection/) (`http.grpc.reflection`)
- [gRPC Methods That Skip Authentication](/rules/http.grpc.unauthenticated/) (`http.grpc.unauthenticated`)
- [gRPC Service Answers Without Credentials](/rules/http.grpc.unauthenticated-service/) (`http.grpc.unauthenticated-service`)
- [gRPC-Web Service Allows Any Origin](/rules/http.grpc.web-cors/) (`http.grpc.web-cors`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
