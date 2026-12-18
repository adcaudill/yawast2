# JBoss lab

JBoss AS 6.1.0 (vulhub's image) for `apps.jboss-invoker`: the HTTP
invoker deserializes what's posted to it, without credentials.

| Port | Server | Expected |
|---|---|---|
| 9361 | JBoss AS 6.1.0 | `app.jboss.cve-2017-12149` (`/invoker/readonly`) and `app.jboss.cve-2015-7501` (`/invoker/JMXInvokerServlet`): firm, certain with `--oob` |
| 9362 | the same, `http-invoker.sar` removed (the mitigation) | nothing |

An interactsh-server (`oast.lab`, token `lab-only-oob-token`, on 9360) is
both servers' DNS, for `--oob`.

```sh
docker compose -f test/labs/jboss/compose.yaml up -d
python3 test/labs/jboss/validate.py
docker compose -f test/labs/jboss/compose.yaml down
```

Without `--oob` the check posts a serialized `java.lang.Integer`:
`/invoker/readonly` fails to cast it to `MarshalledInvocation` (named in
the error page), and the invoker servlets answer with a serialized
`MarshalledValue`. With `--oob` it posts a URLDNS object, whose
deserialization looks a host up. Nothing runs.
