# Unraid lab

The web interface of Unraid, a NAS system, from its public repository, for
`apps.unraid`: CVE-2020-5849 (a path that goes around the sign-in) and
CVE-2020-5847 (PHP run from the query string), both exploited.

| Port | Release | |
|---|---|---|
| 11074 | 6.8.0 | affected |
| 11075 | 6.8.1 | fixed: a redirect to the sign-in |

```sh
docker compose -f test/labs/unraid/compose.yaml up -d --build
python3 test/labs/unraid/validate.py
docker compose -f test/labs/unraid/compose.yaml down
```

The PHP is Unraid's, unchanged, and both flaws are in it. The rest isn't:
the system itself isn't downloadable at these versions any more. `state/`
stands in for the files its `emhttpd` writes (an array that isn't started),
and `nginx.conf` follows the script that writes Unraid's, which is in the
repository since 6.12. One line there is worked out, not copied: a path that
isn't a file goes to `template.php`, as 6.8.0 did by Metasploit's check. PHP
runs as `www-data`, not as root.

The general checks (`http.forbidden-bypass` and the injection checks) don't
find these: the sign-in page links to nothing that takes a parameter.
