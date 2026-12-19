# Ruby Net::FTP lab

vulhub's Sinatra app downloading a file over FTP with Net::FTP, to
validate the generic `inject.cmdi` against CVE-2017-17405: before Ruby
2.4.3, `getbinaryfile` opens the local file with `Kernel#open`, so a file
name starting with `|` runs a command.

| Port | Ruby | Expected (`--level intrusive`) |
|---|---|---|
| 10311 | 2.4.1 (vulhub's image) | `inject.cmdi` on `file` (time-based, firm) |
| 10312 | 2.4.3 (fixed, `fixed/`) | nothing |

The scans start at `download?uri=ftp://ftp:2121/&file=lab.txt`; `ftp/` is
an anonymous FTP server for the app to log in to (the command runs after
the login, before the file is fetched). The app shows nothing of the
command, so only its delay (`|sleep N`) shows it; with `--oob` a lookup
does. The check gained the `open-pipe` form for this: `|command` in place
of the value, as Ruby's `Kernel#open` and Perl's two-argument `open` run
it.

```sh
docker compose -f test/labs/ruby-netftp/compose.yaml up -d --build
python3 test/labs/ruby-netftp/validate.py
docker compose -f test/labs/ruby-netftp/compose.yaml down
```
