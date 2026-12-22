# DrayTek VigorConnect lab

VigorConnect, the server that manages DrayTek's routers, from DrayTek's own
Linux installer, for `apps.vigorconnect`: CVE-2021-20123 and CVE-2021-20124,
two pages that give any file with no sign-in, both exploited.

| Port | Release | |
|---|---|---|
| 11072 | 1.5.2 | affected |
| 11073 | 1.6.1 | fixed: both answer the front page |

```sh
docker compose -f test/labs/vigorconnect/compose.yaml up -d --build
python3 test/labs/vigorconnect/validate.py
docker compose -f test/labs/vigorconnect/compose.yaml down
```

The installer isn't run: the program is a zip at its end. VigorConnect uses
its own SQLite file and the InfluxDB that comes with it; Grafana, for its
charts, is left out. The program is for amd64 only, and runs emulated on
arm64. Each download is about 200 MB.

The general checks don't find these: no page links to the two servlets.
