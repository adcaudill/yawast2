# Session ticket key lab

nginx servers for `tls.ticket-key` and `tls.ticket.key-not-rotated`.

| Port | Server | Expected |
|---|---|---|
| 9571 | nginx with `ssl_session_ticket_key` (a key file, kept across restarts) | the key name is the file's first 16 bytes; against a baseline three days old, reported as not rotated |
| 9572 | nginx with its own key (new each start) | a new key name after a restart; not reported |

```sh
docker compose up -d --build
./validate.py /path/to/yawast
docker compose down
```

`validate.py` scans both, restarts them, and rescans with the first report
as `--baseline`, its finish time moved three days back to stand in for an
earlier scan (and one hour back, which must report nothing).
