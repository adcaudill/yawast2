# Rack range lab

`Rack::Static` serving a stylesheet on Puma (the `redos` lab's
`rack-static/` app), for `http.range-amplification`.

| Port | Rack | Expected |
|---|---|---|
| 10661 | 2.2.8 (CVE-2024-26141) | `http.range.amplified`: the 17-byte stylesheet asked for twenty times in one Range header, answered in twenty parts (1,714 bytes) |
| 10662 | 2.2.8.1 | nothing (416) |

```sh
docker compose -f test/labs/rack-range/compose.yaml up -d --build
python3 test/labs/rack-range/validate.py
docker compose -f test/labs/rack-range/compose.yaml down
```

Before 2.2.8.1 (and 3.0.9.1), `Rack::Files` answered each range a Range
header named, overlapping or not, so one small request got many times the
file back. The check asks a small static file (64 KB at most) for
`bytes=0-,0-,...` twenty times over, and reports a multipart answer ten or
more times the file's size. nginx and Go's `http.ServeContent` ignore
ranges adding up to more than the file; Apache httpd merges them since
2.2.20 (CVE-2011-3192, "Apache Killer").
