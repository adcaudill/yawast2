# PHP imap_open lab

vulhub's mail server test page (MIT; `php/CVE-2018-19518`: the host name
given to `imap_open`), built from `app/`, and a self-hosted
interactsh-server answering the lab's DNS (`*.oast.example.com`), for the
generic `inject.cmdi` with `--oob`.

| Port | Service | Expected (with `--oob`) |
|---|---|---|
| 10873 | interactsh-server (token `lab-only-oob-token`) | |
| 10871 | PHP 5.6.38 (vulhub's image) | `inject.cmdi` on `hostname` (CVE-2018-19518) |
| 10872 | PHP 8.2 (bookworm, imap extension built in) | nothing |

```sh
docker compose -f test/labs/php-imap/compose.yaml up -d --build
python3 test/labs/php-imap/validate.py
docker compose -f test/labs/php-imap/compose.yaml down
```

`imap_open` runs rsh (here, ssh) to reach a host given in its mailbox, so
`x -oProxyCommand=<command>}` runs a command (the brace closes the
mailbox; the command's spaces are tabs). The page answers without
waiting for the command, so a timed `sleep` shows nothing; `inject.cmdi`
now sends this form among its out-of-band lookups (with `getent hosts`
first, as the image has no `nslookup`). Here the lookup arrived through
the `open-pipe` form (`|nslookup …`) too, which suggests c-client runs the
rsh command line through a shell. PHP 5.6.39, 7.1.25 and 7.2.13 turned
rsh off by default (`imap.enable_insecure_rsh`).
