# gRPC services

gRPC services for `http.grpc`, and for the injection checks, which test the
fields of the methods it finds. Built with grpcio (Python) and grpc-go, and
a hand-made gRPC-Web service behind a page that calls it.

```sh
docker compose -f test/labs/grpc/compose.yaml up -d --build
python3 test/labs/grpc/validate.py "$(which yawast)"
```

| Service | Port | What it is |
|---|---|---|
| `grpc-vulnerable` | 9791 | grpcio, cleartext (h2c), with reflection, health, and channelz, taking messages up to 64 MiB. An authentication interceptor checks only unary calls, so `WatchNotes`, a server stream, answers anyone; `AdminService` takes any bearer token. `NotesService` has SQL injection (`SearchNotes`), path traversal (`ReadAttachment`), command injection (`PingHost`), and SSRF (`FetchPreview`); errors carry Python tracebacks. `CreateNote` (a write) and `DeleteNote` (destructive) are counted at 9792. The token is `lab-token`. |
| `grpc-fixed` | 9794 | The same services over TLS (a self-signed certificate), without reflection or channelz (yawast is given `lab.proto` with `--grpc-proto`), every call, unary or streaming, checked for the exact token, safe methods, and generic errors. Counted at 9795. |
| `grpc-go` | 9797 | grpc-go, cleartext, with reflection (v1 and v1alpha), health, and the admin services (channelz). `FileService` needs no credentials; `ReadFile` reads any path; `RemoveFile` is destructive, counted at 9798. `AccountsService` needs the token (an interceptor). grpc-go holds its message limits, compressed or not. |
| `grpc-go`: gateway | 9799 | grpc-gateway, generated with `generate_unbound_methods` (every method as JSON at its gRPC path) and registered in process (`RegisterXxxHandlerServer`), which skips the interceptor: `AccountsService` answers anyone through it. yawast is given the gRPC server with `--grpc` for its schema. |
| `grpc-go`: limits | 9800 | A hand-made gRPC server (net/http, h2c) that refuses a message over 4 MiB on the wire, but decompresses gzip without a limit. |
| `grpc-web` | 9793 | A page whose script calls `lab.search.v1.SearchService/Search` in gRPC-Web's text form (base64). No reflection and no schema: yawast learns the call in the browser and tests its field without one. The search has SQL injection, and CORS echoes any origin with credentials. |
| `grpc-web-fixed` | 9796 | The same page and service, with a parameterized search and no CORS. |

`validate.py` scans all of them at once and checks:

- each service's findings, exactly: rule, and for injection the method's
  field (`SearchNotes.query`, or `Search.#1` by field number where there's
  no schema);
- nothing on `grpc-fixed`, with the token or without;
- the gateway's exposure and its way around authentication, and the limits
  at `--level intrusive`: raised on `grpc-vulnerable`, decompression on the
  limits server, held on `grpc-go`;
- the destructive methods never called, and `CreateNote` not called below
  `--level intrusive`; at `--level intrusive`, `CreateNote` tested and
  `DeleteNote` still never called.

What was found building it:

- A gRPC server answers HTTP/1.1 with HTTP/2's SETTINGS frame. yawast now
  speaks HTTP/2 with prior knowledge (h2c) to such a target from then on,
  and takes its answer to a gRPC call as the target's response.
- grpcio serves reflection as v1alpha only; grpc-go serves both. yawast asks
  for v1, then v1alpha.
- grpcio puts a handler's exception in `grpc-message` with
  `context.abort`; the injection checks read it, as the reply is rendered as
  text (status, message, the reply as JSON).
- A page whose script makes gRPC-Web calls isn't an application shell (it
  has text and links), so the renderer now renders any page whose inline
  script names `application/grpc-web`.
