---
layout: doc
title: "Escape Sequences in What MCP Tools Return"
permalink: /rules/http.mcp.output-escapes/
section: reference
rule: http.mcp.output-escapes
description: "What a Model Context Protocol server's read-only tools, resources, or prompts returned contains ANSI escape sequences or hidden characters."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.mcp.output-escapes</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/150.html">CWE-150</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/116.html">CWE-116</a></p>

## What it means

What a Model Context Protocol server's read-only tools, resources, or prompts returned contains ANSI escape sequences or hidden characters. A terminal client interprets the sequences (hiding text, rewriting what the user saw, changing the window title), and the model reads text the user can't see; content a tool fetches from elsewhere brings its attacker's along.

## How to fix it

Strip escape sequences (CSI, OSC, DCS, and C1 controls) and invisible characters from tool results, resources, and prompts before returning them, especially content fetched from elsewhere.

## How yawast finds it

The [`http.mcp`](/checks/#http.mcp) check (MCP servers): Finds Model Context Protocol servers (stateless Streamable HTTP, sessions, and HTTP+SSE) and tests each: use without credentials or with a made-up token, sessions taken as authentication, Origin validation, header and body mismatches, session IDs, OAuth metadata, instructions and hidden text in tool descriptions, escape sequences in what tools return, and definitions that change; makes the arguments of its tools (read-only ones at every level, others when intrusive) and prompts injection points. It runs at the safe level.

## References

- [Trail of Bits - Deceiving users with ANSI terminal codes in MCP](https://blog.trailofbits.com/2025/04/29/deceiving-users-with-ansi-terminal-codes-in-mcp/)
- [CWE-150](https://cwe.mitre.org/data/definitions/150.html)
- [CWE-116](https://cwe.mitre.org/data/definitions/116.html)

## Related findings

- [MCP Server's Authentication Metadata Is Wrong](/rules/http.mcp.auth-metadata-invalid/) (`http.mcp.auth-metadata-invalid`)
- [MCP Server Doesn't Say How to Authenticate](/rules/http.mcp.auth-metadata-missing/) (`http.mcp.auth-metadata-missing`)
- [MCP Tool Definitions Changed During the Scan](/rules/http.mcp.definitions-changed/) (`http.mcp.definitions-changed`)
- [MCP Server Accepts a Made-up Token](/rules/http.mcp.fake-token-accepted/) (`http.mcp.fake-token-accepted`)
- [MCP Server Accepts Headers That Contradict the Body](/rules/http.mcp.header-mismatch/) (`http.mcp.header-mismatch`)
- [Hidden Text in MCP Tool Descriptions](/rules/http.mcp.hidden-characters/) (`http.mcp.hidden-characters`)
- [MCP Server Doesn't Validate Origin](/rules/http.mcp.origin-not-validated/) (`http.mcp.origin-not-validated`)
- [MCP Tool Argument Holding a Secret Mirrored in a Header](/rules/http.mcp.secret-in-header/) (`http.mcp.secret-in-header`)
- [MCP Session ID Taken as Authentication](/rules/http.mcp.session-as-auth/) (`http.mcp.session-as-auth`)
- [MCP Session Still Works After It Was Ended](/rules/http.mcp.session-not-terminated/) (`http.mcp.session-not-terminated`)
- [Predictable MCP Session IDs](/rules/http.mcp.session-predictable/) (`http.mcp.session-predictable`)
- [Instructions to the Model in MCP Tool Descriptions](/rules/http.mcp.tool-poisoning/) (`http.mcp.tool-poisoning`)
- [MCP Server Answers Without Credentials](/rules/http.mcp.unauthenticated/) (`http.mcp.unauthenticated`)
- [MCP Server Answers Without Credentials (Read-Only Tools)](/rules/http.mcp.unauthenticated-read-only/) (`http.mcp.unauthenticated-read-only`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
