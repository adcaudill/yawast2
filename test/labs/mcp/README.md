# MCP servers

Model Context Protocol servers for `http.mcp`, and for the injection checks,
which test the arguments of the tools it finds. Most are built with the
official SDKs, so what yawast speaks is what real servers speak; one is
hand-made, for the protocol flaws the SDKs don't have.

```sh
docker compose -f test/labs/mcp/compose.yaml up -d --build
python3 test/labs/mcp/validate.py "$(which yawast)"
```

| Service | Port | What it is |
|---|---|---|
| `sdk-vulnerable` | 9681 | Python SDK (`mcp` 2.3.0), Streamable HTTP in both revisions (stateless 2026-07-28, and sessions for older clients). No authentication, no Origin check. Tools with SQL injection (`search_notes`), path traversal (`read_doc`), command injection (`lookup_host`), template injection (`render_greeting`), and SSRF (`fetch_page`); a description with instructions to the model, some hidden in Unicode tag characters (`get_forecast`); a tool that returns ANSI escapes (`motd`); a write tool (`add_note`) and a destructive one (`delete_all_notes`). |
| `sdk-fixed` | 9682 | The same tools, safe, and no poisoned text; OAuth protected resource metadata and authorization server metadata (with S256), a bearer token (`lab-token`), and the SDK's Origin and Host checks. |
| `handmade` | 9683 | Plain Python, a server at each path: `/mcp` (stateless, no check that `Mcp-Method` and `Mcp-Name` match the body, a rug pull after its first call, an `api_key` argument mirrored in a header), `/fake/mcp` (takes any bearer token; its 401 says nothing of how to sign in), `/legacy/mcp` (sessions: counting IDs, kept after `DELETE`, and enough without the token), `/oauth/mcp` (metadata naming another resource, and an authorization server without S256). |
| `sdk-sse` | 9684 | Python SDK, the deprecated HTTP+SSE transport (`/sse`), with `sdk-vulnerable`'s tools. |
| `typescript` | 9685 | TypeScript SDK (`@modelcontextprotocol/server` 2.5.0), both revisions, served at every path under `/mcp`: code injection (`calculate`, `eval`), path traversal (`read_file`), and a destructive tool (`delete_everything`). |

Each server counts calls of its write and destructive tools at `/lab/calls`.
`validate.py` scans all of them at once and checks:

- each server's findings, exactly: rule, path, and for injection the tool
  argument (`search_notes.query`);
- nothing on `sdk-fixed`, without credentials and with `lab-token`;
- the destructive tools never called, and `add_note` not called below
  `--level intrusive`; at `--level intrusive`, `add_note` tested and the
  destructive tool still never called.

What was found building it:

- The Python SDK hides exception text from tool results ("Error executing
  tool search_notes"), so SQL injection there is found by its boolean
  technique, not by errors; search arguments are sampled as `e`, which
  finds something in nearly any collection, so the conditions differ.
- The SDKs refuse headers that contradict the body (-32020) and terminate
  sessions on `DELETE` (404 afterwards); the hand-made server has the flaws.
- The HTTP+SSE transport's replies come on its event stream, so its tools'
  arguments aren't tested for injection (the report notes it); its
  definitions, authentication, and Origin handling are.
- A server mounted at a prefix answers on every path beneath it
  (`typescript`): it's reported once, with the other URLs as `also_at`.
