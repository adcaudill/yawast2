# Apache Airflow lab

Apache Airflow 1.10.10, 1.10.11, and 1.10.15, for `apps.airflow` and
`http.flask-session`. For `apps.airflow`, the two flaws
Metasploit's `apache_airflow_dag_rce` chains for unauthenticated command
execution.

- CVE-2020-13927: the experimental REST API's default authentication
  backend lets anyone in (1.10.11 denies it by default).
- CVE-2020-11978: the example DAG `example_trigger_target_dag`, loaded by
  default, writes its run's `conf["message"]` into `bash_task`'s shell
  command (1.10.11 passes it in an environment variable).

| Port | Airflow | Expected |
|---|---|---|
| 9761 | 1.10.10 | `app.airflow.cve-2020-13927` (certain); `app.airflow.cve-2020-11978` (firm at safe, certain at dangerous) |
| 9762 | 1.10.11 | nothing: ruled out by its version (its API refuses too) |
| 9764 | 1.10.15 | nothing (here only for `http.flask-session`) |

With `http.flask-session`, 1.10.10 and 1.10.11 report
`app.airflow.cve-2020-17526`: their sessions (set on `/admin/` for every
visitor) are signed with the default `secret_key`, `temporary_key`, which
the check verifies offline. 1.10.15 generates its key, and reports
nothing.

Each runs the web server and the scheduler (SequentialExecutor, SQLite)
with the example DAGs, without authentication, as Airflow 1.10 ships. The
images are amd64. The scheduler takes a minute after start to load the
DAGs.

```sh
docker compose -f test/labs/airflow/compose.yaml up -d
yawast scan http://127.0.0.1:9761/ --level dangerous
python3 test/labs/airflow/validate.py   # all four scans at once
docker compose -f test/labs/airflow/compose.yaml down
```

At `--level dangerous` the check unpauses the example DAG, triggers a run
whose message makes the shell print a random marker and the product of two
numbers (`"; echo yawast-<random>-$((a*b)); #`), reads the product in the
task's log (`/admin/airflow/get_logs_with_metadata`), and pauses the DAG
again. The run, about 40 seconds with the scheduler's defaults, stays in
the DAG's history. Below dangerous it only reads: `/api/experimental/test`
and the task's details.

`validate.py` runs the scans with the crawl (which finds the version) and
selects the check by `apps.air*`, so that 1.10.11's version can rule it
out, as in a full scan. It also checks the DAG is paused afterwards.
