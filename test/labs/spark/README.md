# Apache Spark lab

Apache Spark standalone masters (Bitnami's legacy images), for
`apps.spark` (CVE-2022-33891, what Metasploit's
`apache_spark_rce_cve_2022_33891` uses): with `spark.acls.enable`, the web
UI checks a request's `doAs` user by running `id -Gn <user>` in a shell, so
a backticked `doAs` runs as a command.

| Port | Spark | Expected |
|---|---|---|
| 9801 | 3.2.1, ACLs on | `app.spark.cve-2022-33891`: firm at safe, certain with `--oob` or at intrusive |
| 9802 | 3.2.1, ACLs off (the default) | nothing: `doAs` is ignored |
| 9803 | 3.2.2, ACLs on | nothing: ruled out by its version (run with `--stack off`, it shows no delay) |
| 9800 | interactsh-server (API), answering `*.oast.lab` for the masters | token `lab-only-oob-token` |

```sh
docker compose -f test/labs/spark/compose.yaml up -d
yawast scan http://127.0.0.1:9801/ --level intrusive
python3 test/labs/spark/validate.py   # all three, at safe, with --oob, and at intrusive
docker compose -f test/labs/spark/compose.yaml down
```

The check asks first with a random `doAs` user: a 403 ("User ... is not
authorized to access this page") means ACLs are on. Then: with `--oob`, a
`doAs` that looks up the callback host; at intrusive, `sleep 4` and
`sleep 7`, each timed against a random user before and after; otherwise,
an affected version with ACLs on is firm, with nothing run.
