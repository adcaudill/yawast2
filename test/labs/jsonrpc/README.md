# JSON-RPC services

JSON-RPC services for `http.jsonrpc`, and for the injection checks, which
test the parameters of the methods it finds: real products whose open RPC
hands out control (geth, aria2), each beside a safe configuration, and a
hand-made service with the flaws an application's own JSON-RPC API has.

```sh
docker compose -f test/labs/jsonrpc/compose.yaml up -d --build
python3 test/labs/jsonrpc/validate.py "$(which yawast)"
```

| Service | Port | What it is |
|---|---|---|
| `geth` | 9761 | geth 1.16.7 in dev mode, its HTTP RPC with the `admin`, `debug`, and `txpool` namespaces, CORS `*`, and the dev mode's unlocked account. |
| `geth-fixed` | 9762 | geth with only `eth`, `net`, and `web3`, no accounts, no CORS. |
| `aria2` | 9763 | aria2 1.37 with `--enable-rpc --rpc-listen-all --rpc-allow-origin-all` and no `--rpc-secret`. |
| `aria2-fixed` | 9764 | aria2 with `--rpc-secret` (it still lists its methods without it, by design). |
| `transmission` | 9767 | Transmission 4.0.6 (linuxserver) without a password: its RPC (`/transmission/rpc`, close to JSON-RPC) answers anyone who echoes its session header. |
| `transmission-fixed` | 9768 | Transmission with a password (401). |
| `app` | 9765 | A JSON-RPC 2.0 service with an OpenRPC document (`rpc.discover`): SQL injection (`notes.search`), path traversal (`docs.read`), command injection (`net.lookup`), a write (`notes.add`) and a destructive method (`notes.delete`), counted at `/calls`; `account.getProfile` wants a token but takes any, while the rest need none; tracebacks in `error.data`; batches of any size beside `auth.login`; CORS that echoes any origin; and a page whose script calls `reports.lookup`, which the document leaves out (SQL injection), learned in the browser. |
| `app-fixed` | 9766 | Every method wants the exact token (`lab-token`), no document, no batches, generic errors, no CORS, safe methods. |

`validate.py` scans all of them at once and checks each one's findings
exactly (rule, endpoint, and for injection the method's parameter), nothing
on the fixed services (the app with the token and without), and the safety
model: `notes.delete` never called, `notes.add` only at `--level intrusive`.

What was found building it:

- A JSON-RPC call is always a POST, so a captured call's points were tested
  only at intrusive, whatever the method did, and a destructive one could be
  sent. `discovery.render` now classifies captured JSON-RPC calls by their
  method (read-only at every level, destructive never) and names their
  points after it (`reports.lookup.term`).
- geth's dev mode always holds an unlocked account, which `eth_accounts`
  shows: that alone is reported (an exposed node with keys). The fixed geth
  isn't in dev mode.
- Transmission checks a call's address, then its credentials, then its
  session: a 409 with `X-Transmission-Session-Id` means the call got past
  authentication, and a second call with the header answers.
- aria2 with a secret refuses every call, a method that doesn't exist
  included, but lists its methods without the secret: it's recognized from
  their names, and a known product's method list isn't reported.
