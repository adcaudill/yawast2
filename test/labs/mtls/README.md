# Mutual TLS

Servers that want a TLS client certificate, for `--client-cert` (the HTTP
client, the headless browser, and gRPC) and `tls.client-cert`. The
certificates are made when the lab starts (`gencerts.sh`, into `./certs`):
a CA, the servers' certificate, and a client certificate the CA signed, as
PEM and as PKCS#12 (password `lab-p12`).

```sh
docker compose -f test/labs/mtls/compose.yaml up -d --build
python3 test/labs/mtls/validate.py "$(which yawast)"
```

| Service | Port | What it is |
|---|---|---|
| `required` | 9741 | nginx with `ssl_verify_client on` (the lab's CA), in front of an app with a sign-in form (alice / `lab-password-123`) and a search for signed-in users with SQL injection. |
| `broken` | 9742 | nginx with `ssl_verify_client optional_no_ca`, and an app that wants a certificate subject whatever nginx's verification said: any certificate passes. |
| `optional` | 9743 | nginx with `ssl_verify_client optional` (the lab's CA): public pages for anyone, an admin page for a verified certificate; an invalid one is refused. |
| `grpc` | 9744 | grpcio over mutual TLS (`require_client_auth`), with reflection and a search with SQL injection. |

`validate.py` scans all of them at once and checks:

- with the certificate as PEM and as PKCS#12, the browser signs in to
  `required` and the crawl reaches the search behind it (SQL injection
  found): the browser goes through yawast's own proxy, which presents the
  certificate;
- `broken` is reported (`tls.client-cert.untrusted-accepted`), `optional`
  and `required` aren't, and each is recorded as requiring a certificate or
  not;
- gRPC over mutual TLS: reflection, error details, and SQL injection found;
- a scan of `required` without a certificate says one is needed.

What was found building it:

- Go's TLS client presents a certificate only if it chains to a CA the
  server names, and otherwise sends none, silently. That hid the `broken`
  server (the made-up certificate was never sent) and would drop a real one
  issued by an intermediate the server doesn't list. yawast presents its
  certificate whatever the server names, as curl does.
- nginx with `ssl_verify_client on` finishes TLS 1.3's handshake without a
  certificate and answers 400 ("No required SSL certificate was sent"), so a
  scan without one gets pages, not an error; `tls.client-cert` notes that
  one is needed.
- Chrome takes client certificates only from the system's store. The
  browser goes through a local proxy that answers its TLS itself (the scan's
  browser ignores certificate errors) and presents the certificate onward,
  for the target's hosts only; loopback targets are sent through it too.
- "Without credentials" means without the client certificate as well: the
  gRPC server's reflection was reported as answering anyone, which it
  doesn't.
