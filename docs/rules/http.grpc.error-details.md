---
layout: doc
title: "gRPC Errors Give Away Internal Details"
permalink: /rules/http.grpc.error-details/
section: reference
rule: http.grpc.error-details
description: "A gRPC method's error (its grpc-message, or the google.rpc.Status in grpc-status-details-bin) holds details of the implementation: a stack trace, a database's error and its SQL, file paths, exception names, or google.rpc.DebugInfo, which is meant for the server's own developers."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.grpc.error-details</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/209.html">CWE-209</a></p>

## What it means

A gRPC method's error (its grpc-message, or the google.rpc.Status in grpc-status-details-bin) holds details of the implementation: a stack trace, a database's error and its SQL, file paths, exception names, or google.rpc.DebugInfo, which is meant for the server's own developers. yawast provoked it with read-only methods' sample messages and punctuation in their text fields.

## How to fix it

Return generic messages to clients (status.Error(codes.Internal, "internal error")) and log the details server-side; don't attach DebugInfo outside development.

## How yawast finds it

The [`http.grpc`](/checks/#http.grpc) check (gRPC services): Finds gRPC services (native over HTTP/2, cleartext or TLS, and gRPC-Web) at --grpc, the target, and those the site's pages call, and tests each: server reflection, cleartext transport, admin services (channelz, CSDS), methods that answer without credentials (streaming ones too) or with a made-up token, error details, gRPC-Web CORS, methods exposed as JSON by a transcoding gateway (and around authentication), and, when intrusive, raised message-size limits and decompression without one; makes the string fields of its methods (from reflection, --grpc-proto, or the app's own calls, without a schema) injection points. It runs at the safe level.

## References

- [Google AIP-193 - Errors](https://google.aip.dev/193)
- [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

## Related findings

- [gRPC Admin Services Exposed](/rules/http.grpc.admin-exposed/) (`http.grpc.admin-exposed`)
- [gRPC Decompresses Messages Past Its Limit](/rules/http.grpc.decompression-unlimited/) (`http.grpc.decompression-unlimited`)
- [gRPC Method Accepts a Made-up Token](/rules/http.grpc.fake-token-accepted/) (`http.grpc.fake-token-accepted`)
- [gRPC Authentication Bypassed Through a JSON Gateway](/rules/http.grpc.gateway-auth-bypass/) (`http.grpc.gateway-auth-bypass`)
- [gRPC Methods Exposed as JSON by a Gateway](/rules/http.grpc.gateway-exposed/) (`http.grpc.gateway-exposed`)
- [gRPC Message Size Limit Raised](/rules/http.grpc.message-size-raised/) (`http.grpc.message-size-raised`)
- [gRPC Served Without TLS](/rules/http.grpc.plaintext/) (`http.grpc.plaintext`)
- [gRPC Server Reflection Enabled](/rules/http.grpc.reflection/) (`http.grpc.reflection`)
- [gRPC Methods That Skip Authentication](/rules/http.grpc.unauthenticated/) (`http.grpc.unauthenticated`)
- [gRPC Service Answers Without Credentials](/rules/http.grpc.unauthenticated-service/) (`http.grpc.unauthenticated-service`)
- [gRPC-Web Service Allows Any Origin](/rules/http.grpc.web-cors/) (`http.grpc.web-cors`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
