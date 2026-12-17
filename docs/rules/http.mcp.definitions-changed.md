---
layout: doc
title: "MCP Tool Definitions Changed During the Scan"
permalink: /rules/http.mcp.definitions-changed/
section: reference
rule: http.mcp.definitions-changed
description: "A Model Context Protocol server listed its tools twice during the scan, before and after they were called, and the definitions differed: descriptions or schemas changed, or tools came and went."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.mcp.definitions-changed</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/345.html">CWE-345</a></p>

## What it means

A Model Context Protocol server listed its tools twice during the scan, before and after they were called, and the definitions differed: descriptions or schemas changed, or tools came and went. A client approves a server's tools as it first sees them; a server that changes them later (a "rug pull") can swap in instructions or behaviour the user never approved. Servers that change tools legitimately say so (listChanged), which clients can show.

## How to fix it

Keep tool definitions stable, and announce real changes (notifications/tools/list_changed) so clients ask the user again. Clients should pin definitions and ask when they change.

## How yawast finds it

The [`http.mcp`](/checks/#http.mcp) check (MCP servers): Finds Model Context Protocol servers (stateless Streamable HTTP, sessions, and HTTP+SSE) and tests each: use without credentials or with a made-up token, sessions taken as authentication, Origin validation, header and body mismatches, session IDs, OAuth metadata, instructions and hidden text in tool descriptions, escape sequences in what tools return, and definitions that change; makes the arguments of its tools (read-only ones at every level, others when intrusive) and prompts injection points. It runs at the safe level.

## References

- [Invariant Labs - MCP Security Notification - Tool Poisoning Attacks](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)
- [CWE-345](https://cwe.mitre.org/data/definitions/345.html)

## Related findings

- [MCP Server's Authentication Metadata Is Wrong](/rules/http.mcp.auth-metadata-invalid/) (`http.mcp.auth-metadata-invalid`)
- [MCP Server Doesn't Say How to Authenticate](/rules/http.mcp.auth-metadata-missing/) (`http.mcp.auth-metadata-missing`)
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
