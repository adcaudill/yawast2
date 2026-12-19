# MLflow lab

MLflow's tracking server with its model registry, from the official
images (no authentication, as MLflow ships), for `apps.mlflow`.

| Port | MLflow | Expected |
|---|---|---|
| 10736 | 2.2.0 | `app.mlflow.cve-2023-2780` (CVE-2023-1177 noted: before 2.2.1), `app.mlflow.cve-2023-2356` |
| 10737 | 2.3.0 | `app.mlflow.cve-2023-2356` |
| 10738 | 2.3.1 | nothing |

```sh
docker compose -f test/labs/mlflow/compose.yaml up -d
python3 test/labs/mlflow/validate.py
docker compose -f test/labs/mlflow/compose.yaml down
```

A model version's artifacts are the files of the directory its `source`
names, served by `/model-versions/get-artifact`. The check registers a
model (`yawast-<random>`), adds a version whose source is `/etc` in a form
the release lets through, asks for the artifact `passwd`, and deletes the
model; the lab showed which form each release takes:

- `file://localhost/etc/`: before 2.3.0 (CVE-2023-2780, the bypass of
  CVE-2023-1177's fix in 2.2.1, which refused `file:///etc/` and `/etc/`;
  2.2.0's image refuses those too, so the check names CVE-2023-1177 from
  the release, `/version`).
- `//etc/`: before 2.3.1 (CVE-2023-2356). 2.3.0 serves it, 2.3.1 refuses
  it.

Not shown: the `#` fragment traversals of 2.9.x (CVE-2023-6909,
CVE-2024-1483). An experiment's `artifact_location` with a fragment is
accepted by 2.9.1 and 2.9.2 (2.12.1 refuses it), but every way of reading
through it that was tried hit the artifact proxy's assertion (500), with
artifacts served by the tracking server as 2.x does by default.
