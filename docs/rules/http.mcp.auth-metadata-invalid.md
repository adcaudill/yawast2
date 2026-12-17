---
layout: doc
title: "MCP Server's Authentication Metadata Is Wrong"
permalink: /rules/http.mcp.auth-metadata-invalid/
section: reference
rule: http.mcp.auth-metadata-invalid
description: "A Model Context Protocol server's protected resource metadata (RFC 9728), or its authorization server's metadata (RFC 8414), says something that breaks or weakens signing in: a resource that isn't the server's URL (so tokens are requested for another audience), no authorization server, one over plain HTTP, an issuer that doesn't match, no PKCE with S256 (MCP clients must refuse to sign in), or a scope that grants everything."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.mcp.auth-metadata-invalid</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/1390.html">CWE-1390</a></p>

## What it means

A Model Context Protocol server's protected resource metadata (RFC 9728), or its authorization server's metadata (RFC 8414), says something that breaks or weakens signing in: a resource that isn't the server's URL (so tokens are requested for another audience), no authorization server, one over plain HTTP, an issuer that doesn't match, no PKCE with S256 (MCP clients must refuse to sign in), or a scope that grants everything. The evidence lists the problems.

## How to fix it

Make the metadata's resource the server's exact URL, name HTTPS authorization servers, have them list S256 in code_challenge_methods_supported and their own issuer, and offer narrow scopes.

## How yawast finds it

The [`http.mcp`](/checks/#http.mcp) check (MCP servers): Finds Model Context Protocol servers (stateless Streamable HTTP, sessions, and HTTP+SSE) and tests each: use without credentials or with a made-up token, sessions taken as authentication, Origin validation, header and body mismatches, session IDs, OAuth metadata, instructions and hidden text in tool descriptions, escape sequences in what tools return, and definitions that change; makes the arguments of its tools (read-only ones at every level, others when intrusive) and prompts injection points. It runs at the safe level.

## References

- [MCP - Authorization Server Discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)
- [RFC 9728 - OAuth 2.0 Protected Resource Metadata](https://www.rfc-editor.org/rfc/rfc9728)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-1390](https://cwe.mitre.org/data/definitions/1390.html)

## Related findings

- [MCP Server Doesn't Say How to Authenticate](/rules/http.mcp.auth-metadata-missing/) (`http.mcp.auth-metadata-missing`)
- [MCP Tool Definitions Changed During the Scan](/rules/http.mcp.definitions-changed/) (`http.mcp.definitions-changed`)
- [MCP Server Accepts a Made-up Token](/rules/http.mcp.fake-token-accepted/) (`http.mcp.fake-token-accepted`)
- [MCP Server Accepts Headers That Contradict the Body](/rules/http.mcp.header-mismatch/) (`http.mcp.header-mismatch`)
- [Hidden Text in MCP Tool Descriptions](/rules/http.mcp.hidden-characters/) (`http.mcp.hidden-characters`)
- [MCP Server Doesn't Validate Origin](/rules/http.mcp.origin-not-validated/) (`http.mcp.origin-not-validated`)
- [Escape Sequences in What MCP Tools Return](/rules/http.mcp.output-escapes/) (`http.mcp.output-escapes`)
- [MCP Tool Argument Holding a Secret Mirrored in a Header](/rules/http.mcp.secret-in-header/) (`http.mcp.secret-in-header`)
- [MCP Session ID Taken as Authentication](/rules/http.mcp.session-as-auth/) (`http.mcp.session-as-auth`)
- [MCP Session Still Works After It Was Ended](/rules/http.mcp.session-not-terminated/) (`http.mcp.session-not-terminated`)
- [Predictable MCP Session IDs](/rules/http.mcp.session-predictable/) (`http.mcp.session-predictable`)
- [Instructions to the Model in MCP Tool Descriptions](/rules/http.mcp.tool-poisoning/) (`http.mcp.tool-poisoning`)
- [MCP Server Answers Without Credentials](/rules/http.mcp.unauthenticated/) (`http.mcp.unauthenticated`)
- [MCP Server Answers Without Credentials (Read-Only Tools)](/rules/http.mcp.unauthenticated-read-only/) (`http.mcp.unauthenticated-read-only`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
