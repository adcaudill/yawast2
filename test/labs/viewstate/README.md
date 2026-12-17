# ViewState lab

ASP.NET WebForms and JavaServer Faces pages, for validating
`http.viewstate`: ASP.NET `__VIEWSTATE` without a MAC, and JSF client-side
state that is neither encrypted nor signed. Both are deserialized by the
server, so a client that can forge them can run code there.

| Service | Port | What |
|---|---|---|
| aspnet-nomac | 8920 | WebForms on Mono 6.12 (xsp4), `enableViewStateMac="false"` |
| aspnet-mac | 8921 | the same, the default (a MAC) |
| aspnet-encrypted | 8922 | a MAC, and `viewStateEncryptionMode="Always"` |
| myfaces-client-plain | 8923 | MyFaces 2.2 on Tomcat 9, client-side state, `USE_ENCRYPTION=false` |
| myfaces-client | 8924 | MyFaces 2.2, client-side state (encrypted, the default) |
| myfaces-server | 8925 | MyFaces 2.2, server-side state (the default) |
| mojarra22-client | 8926 | Mojarra 2.2, client-side state, defaults |
| mojarra21-client | 8927 | Mojarra 2.1, client-side state, defaults |

Microsoft's ASP.NET (.NET Framework) needs Windows, which Linux containers
can't run: Mono is the closest. `http.viewstate`'s parser for Microsoft's
format is tested against published states and hand-built ones in
`checks/web/viewstate_test.go`.

`http.viewstate.known-key` (a MAC made with a published machineKey) isn't
in this lab either: Mono's MAC scheme isn't .NET's, and Mono can't even
load the published keys (its key parser wants other lengths). Its legacy
and 4.5 verification is tested in `internal/knownkeys` against states
yawast signed that badsecrets, an independent implementation built
against IIS, verified for the same key and mode.

## Running it

```sh
docker compose -f test/labs/viewstate/compose.yaml up -d --build
python3 test/labs/viewstate/probe.py "$(which yawast)"
docker compose -f test/labs/viewstate/compose.yaml down
```

`probe.py` scans each service (`recon.root`, `discovery.crawl`,
`http.viewstate`) and compares the findings with
[expected.json](expected.json).

## What it showed

| service | ViewState | found |
|---|---|---|
| aspnet-nomac | `FF 01`, the state, then zeros to the end | no MAC (firm) |
| aspnet-mac | the same, then a 32-byte MAC (HMAC-SHA256) | - |
| aspnet-encrypted | random bytes | - |
| myfaces-client-plain | `rO0AB...`: a Java serialized object | unencrypted (certain) |
| myfaces-client | random bytes | - |
| myfaces-server | a short encrypted token | - |
| mojarra22-client | random bytes (encrypted by default since 2.2) | - |
| mojarra21-client | `H4sI...`: gzip of a Java serialized object | unencrypted (certain) |

- Mono's ViewState isn't laid out as Microsoft's: its token numbers differ
  (its first, `0C`, is a one-byte token in Microsoft's format), and it pads
  the state with zeros to the size of its buffer, the MAC after the
  padding. The check parses Microsoft's format exactly (no MAC: the state
  ends at the last byte, certain) and, where that doesn't fit, recognizes
  Mono's padding (firm).
- Mojarra before 2.2 sends client-side state unencrypted by default; 2.2
  encrypts it. MyFaces encrypts by default, and its server-side state
  token is encrypted too.
- The Debian 10 repositories the Mono image uses have moved to
  `archive.debian.org`, including the security archive xsp4's dependencies
  need.
