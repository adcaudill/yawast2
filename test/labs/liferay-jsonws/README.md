# Liferay JSON web services lab

Liferay Portal, for `apps.liferay-jsonws` (CVE-2020-7961). Each needs
about 2 GB of memory and a few minutes to start.

| Port | Liferay | Expected |
|---|---|---|
| 10895 | 7.2.0 CE GA1 (vulhub's image) | `app.liferay.cve-2020-7961` |
| 10896 | 7.2.1 CE GA2 (Liferay's image) | nothing |

```sh
docker compose -f test/labs/liferay-jsonws/compose.yaml up -d
python3 test/labs/liferay-jsonws/validate.py
docker compose -f test/labs/liferay-jsonws/compose.yaml down
```

Before 7.2.1 GA2, a JSONWS parameter can name its own class
(`+defaultData:<class>`), which Jodd JSON builds from the value before
the service's permission check. vulhub's proof has c3p0's
`WrapperConnectionPoolDataSource` deserialize a reference whose class
comes from a URL. The check gives `userOverridesAsString` a random marker
that isn't hex instead: c3p0 answers "Failed to parse stringified
userOverrides" with the marker, which shows the class built and its
setter called, and nothing is deserialized or fetched. 7.2.1 GA2 answers
that the class "is not allowed to be instantiated".

The request has to be sent without a session: with a session and its
`p_auth`, Liferay checks the guest's access first and answers "Access
denied" before it reads the parameters. (Swapping the URL in vulhub's
serialized reference for an out-of-band host shows the same: 7.2.0 fetched
`/YawastProbe.class` from it, and failed on what came back.)
