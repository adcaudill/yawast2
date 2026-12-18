# Jenkins lab

For `apps.jenkins-cli` (CVE-2024-23897): Jenkins's CLI parser replaces an
argument `@<file>` with the file's lines.

| Port | Jenkins | Expected |
|---|---|---|
| 9961 | 2.441 (vulhub's image) | `app.jenkins.cve-2024-23897` |
| 9962 | 2.442 (the official image, setup wizard off) | nothing; its version rules the check out |

```sh
docker compose -f test/labs/jenkins/compose.yaml up -d
python3 test/labs/jenkins/validate.py
docker compose -f test/labs/jenkins/compose.yaml down
```

The check runs the CLI over HTTP (two POSTs to `/cli?remoting=false`
sharing a `Session` UUID: the download side reads the output, the upload
side sends the frames) with `who-am-i @/proc/sys/kernel/ostype`: a
vulnerable Jenkins answers "No argument is allowed: Linux", a fixed one
names the literal argument. `who-am-i` is open to every user; the file
holds nothing secret.
