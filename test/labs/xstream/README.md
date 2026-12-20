# XStream lab

vulhub's XStream sample (MIT; `base/xstream`: a Spring Boot app reading the
request body with XStream), built from `app/`, and a self-hosted
interactsh-server answering the lab's DNS (`*.oast.example.com`), for
`inject.deserialization` with `--oob`.

| Port | Service | Expected (with `--oob`) |
|---|---|---|
| 10844 | interactsh-server (token `lab-only-oob-token`) | |
| 10845 | XStream 1.4.16 | `inject.deserialization`, key `CVE-2021-29505` (out of band), and the structural finding |
| 10846 | XStream 1.4.17 | the structural finding only |

```sh
docker compose -f test/labs/xstream/compose.yaml up -d --build
python3 test/labs/xstream/validate.py
docker compose -f test/labs/xstream/compose.yaml down
```

The app's root element is an alias (`user`), so the validator gives the
request as `--data` with the class's full name, which XStream also takes.
Both releases deserialize the body's types (the structural finding).
With `--oob`, the check also sends the XStream body's endpoint vulhub's
CVE-2021-29505 chain (a `PriorityQueue` whose comparison reaches an RMI
registry through `RegistryImpl_Stub`, past the deny list through 1.4.16)
naming the out-of-band host: 1.4.16 looks it up and tries to connect;
1.4.17 refuses the types. Nothing is answered on the connection, so
nothing runs.
