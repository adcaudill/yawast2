# HTTP/2 request smuggling lab (H2.CL)

For `http.smuggling.h2` at `--level dangerous`: Varnish with HTTP/2 on, in
front of an HTTP/1.1 back end, in the release with VSV00007
(CVE-2021-36740) and the release that fixed it.

| Port | Front end | Expected |
|---|---|---|
| 9611 | Varnish 6.6.0 | `http.smuggling`, H2.CL, certain |
| 9612 | Varnish 6.6.1 (fixed) | nothing |

Before 6.6.1, Varnish passed an HTTP/2 request's `content-length` on to the
back end unchecked, with every byte of the DATA frames. A `content-length`
longer than the body leaves the back end waiting for the rest (the timing
probe), and a shorter one leaves the remainder on the back-end connection
as the start of the next request (the confirmation). 6.6.1 resets the
stream for both.

- `app.py`, the back end: HTTP/1.1 with keep-alive, reading each body by
  Content-Length before answering, as an application does (nginx answers a
  POST to a static file without reading its body, which hides the timing).
  It logs each request with Varnish's port, so `docker compose logs app`
  shows the smuggled request on the connection after the one that left it.
- `default.vcl`: every request passed to the back end, none cached.
- haproxy gives each Varnish TLS (offering `h2`), passing the decrypted
  bytes on unchanged; Varnish has no TLS of its own.

These releases have no arm64 images, so on Apple silicon they run under
emulation.

```sh
docker compose -f test/labs/h2-smuggling/compose.yaml up -d
python3 test/labs/h2-smuggling/validate.py "$(which yawast)"
docker compose -f test/labs/h2-smuggling/compose.yaml down -v
```

## What it showed

- The front end may hand out the poisoned back-end connection only once
  it's back in its pool, and a pool handing out the most recently used
  connection won't return to it if a newer one is used first: the check
  waits a second before its follow-up requests, then sends a burst at once
  if they missed. With the pause, the first follow-up got the smuggled
  request's 404 on three runs of three.
