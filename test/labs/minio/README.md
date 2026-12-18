# MinIO lab

MinIO RELEASE.2023-02-27T18-10-45Z (vulhub's image) for
`apps.minio-bootstrap` (CVE-2023-28432): in cluster mode,
`/minio/bootstrap/v1/verify` answers anyone with the server's
environment, the root credentials with it.

| Port | Deployment | Expected |
|---|---|---|
| 10121 | three-node cluster (node1; each node keeps a volume) | `app.minio.cve-2023-28432` |
| 10122 | the same release, a single node | nothing: the flaw is in the cluster bootstrap (400) |

MinIO's fixed images now need a registry login, and its binary archive is
gone (410), so the negative case is the deployment the flaw doesn't reach.
The console is off (`MINIO_BROWSER=off`): with it on, the root redirects
browsers to a console on a random port.

```sh
docker compose -f test/labs/minio/compose.yaml up -d
python3 test/labs/minio/validate.py
docker compose -f test/labs/minio/compose.yaml down -v
```

The check keeps only the environment's variable names; `validate.py`
confirms the lab's root password is nowhere in the report.
