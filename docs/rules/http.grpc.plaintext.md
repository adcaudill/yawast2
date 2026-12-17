---
layout: doc
title: "gRPC Served Without TLS"
permalink: /rules/http.grpc.plaintext/
section: reference
rule: http.grpc.plaintext
description: "A gRPC server answers over cleartext HTTP/2 (h2c)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.grpc.plaintext</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

A gRPC server answers over cleartext HTTP/2 (h2c). Every call's metadata, including its bearer tokens and API keys, and every message cross the network readable, and can be changed in transit by anyone on the path.

## How to fix it

Serve gRPC over TLS (credentials.NewTLS in grpc-go, or TLS at the proxy in front of it), and use mutual TLS between services; keep cleartext listeners bound to 127.0.0.1 for local development only.

## How yawast finds it

The [`http.grpc`](/checks/#http.grpc) check (gRPC services): Finds gRPC services (native over HTTP/2, cleartext or TLS, and gRPC-Web) at --grpc, the target, and those the site's pages call, and tests each: server reflection, cleartext transport, admin services (channelz, CSDS), methods that answer without credentials (streaming ones too) or with a made-up token, error details, gRPC-Web CORS, methods exposed as JSON by a transcoding gateway (and around authentication), and, when intrusive, raised message-size limits and decompression without one; makes the string fields of its methods (from reflection, --grpc-proto, or the app's own calls, without a schema) injection points. It runs at the safe level.

## References

- [gRPC - Authentication (TLS)](https://grpc.io/docs/guides/auth/)
- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [gRPC Admin Services Exposed](/rules/http.grpc.admin-exposed/) (`http.grpc.admin-exposed`)
- [gRPC Decompresses Messages Past Its Limit](/rules/http.grpc.decompression-unlimited/) (`http.grpc.decompression-unlimited`)
- [gRPC Errors Give Away Internal Details](/rules/http.grpc.error-details/) (`http.grpc.error-details`)
- [gRPC Method Accepts a Made-up Token](/rules/http.grpc.fake-token-accepted/) (`http.grpc.fake-token-accepted`)
- [gRPC Authentication Bypassed Through a JSON Gateway](/rules/http.grpc.gateway-auth-bypass/) (`http.grpc.gateway-auth-bypass`)
- [gRPC Methods Exposed as JSON by a Gateway](/rules/http.grpc.gateway-exposed/) (`http.grpc.gateway-exposed`)
- [gRPC Message Size Limit Raised](/rules/http.grpc.message-size-raised/) (`http.grpc.message-size-raised`)
- [gRPC Server Reflection Enabled](/rules/http.grpc.reflection/) (`http.grpc.reflection`)
- [gRPC Methods That Skip Authentication](/rules/http.grpc.unauthenticated/) (`http.grpc.unauthenticated`)
- [gRPC Service Answers Without Credentials](/rules/http.grpc.unauthenticated-service/) (`http.grpc.unauthenticated-service`)
- [gRPC-Web Service Allows Any Origin](/rules/http.grpc.web-cors/) (`http.grpc.web-cors`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
