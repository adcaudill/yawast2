# Services that shouldn't face the internet

Real servers on their standard ports, bound to 127.0.0.1, for the port
scan's exposed-service findings (`network.ports`, opt-in).

| Port | Service | Rule |
|---|---|---|
| 21 | vsftpd-like FTP (delfer/alpine-ftp-server) | `network.service.cleartext` |
| 23 | busybox telnetd | `network.service.cleartext` |
| 5900 | x11vnc | `network.service.remote-access` |
| 3306 | MySQL 8.4 | `network.service.database` |
| 5432 | PostgreSQL 16 | `network.service.database` |
| 6379 | Redis 7 | `network.service.database`, `network.service.no-auth` (no password) |
| 27017 | MongoDB 7 | `network.service.database` |
| 8088 | nginx | the web target |

```sh
docker compose -f test/labs/exposed-services/compose.yaml up -d --build
yawast scan http://127.0.0.1:8088/ --level intrusive --enable network.ports --checks 'recon.root,network.ports' --compliance pci-dss
docker compose -f test/labs/exposed-services/compose.yaml down
```

## Results

All seven found. FTP (`220 Welcome ...`), telnet (option negotiation),
VNC (`RFB 003.008`), and MySQL (its handshake: `MySQL 8.4.13`) identified
themselves, so they're certain. PostgreSQL, Redis, and MongoDB wait for the
client, so they're firm, by port. With `--compliance pci-dss`, 1.4.2 and
2.2.7 are potential violations.

The ports must be free on the machine running the lab (the scan reports
whatever else listens on them, too).
