# Apache ActiveMQ lab

ActiveMQ from vulhub's images, for `apps.activemq` (CVE-2023-46604):
OpenWire instantiates the exception class a client's ExceptionResponse
names, with its message; Spring's `ClassPathXmlApplicationContext` and a
URL make the broker fetch a bean definition and run it.

| Port | What |
|---|---|
| 61616, 9891 (console) | ActiveMQ 5.17.3 (vulnerable) at start; 6.1.1 (fixed, the "fixed" profile) after `validate.py` swaps it in |
| 9890 | interactsh-server (API), answering `*.oast.lab` (DNS and HTTP) for the brokers; token `lab-only-oob-token` |

| Broker | Without `--oob` | With `--oob` |
|---|---|---|
| 5.17.3 | `app.activemq.cve-2023-46604`, firm (its version) | certain (it fetched the URL) |
| 6.1.1 | nothing | nothing |

```sh
docker compose -f test/labs/activemq/compose.yaml up -d
python3 test/labs/activemq/validate.py   # swaps 6.1.1 in partway
docker compose -f test/labs/activemq/compose.yaml --profile fixed down
```

The check uses OpenWire on 61616 of the target's host, so one broker is up
at a time. The broker reports its version in the WireFormatInfo it sends
on connecting; the check sends the ExceptionResponse only to an affected
release, and only with `--oob`. What the broker fetches from the callback
host isn't a bean definition, so nothing is created.
