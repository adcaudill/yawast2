# WSO2 lab

WSO2 Identity Server from the official images (HTTPS on 9443, with their
own certificates), for `apps.wso2`.

| Port | Identity Server | Expected |
|---|---|---|
| 10796 | 5.11.0 | `app.wso2.cve-2022-29464` |
| 10797 | 7.0.0 | nothing |

```sh
docker compose -f test/labs/wso2/compose.yaml up -d   # about a minute to start
python3 test/labs/wso2/validate.py
docker compose -f test/labs/wso2/compose.yaml down
```

`/fileupload/toolsAny` takes uploads without authentication and writes
each file where its form field's name leads, `../` included. The check
(at `--level intrusive`) uploads a random marker as
`../../../../repository/deployment/server/webapps/authenticationendpoint/yw<random>.txt`
and reads it back at `/authenticationendpoint/yw<random>.txt`. A JSP
there would run; the text file runs nothing, but it stays. 7.0.0 answers
the upload 401. No fixed 5.x or API Manager 4.x image is published
(the fixes were patches), so the fixed side is Identity Server 7.0.0.
