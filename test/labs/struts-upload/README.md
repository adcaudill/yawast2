# Struts upload lab

vulhub's Struts 2 upload sample (MIT; `base/struts2/s2-067`, Apache License
sample code: one action saving an upload under `upload/`), built from
`app/` against three releases, for `apps.struts-upload`.

| Port | Struts | Expected |
|---|---|---|
| 10831 | 2.5.32 | `app.struts.cve-2023-50164` (S2-066), `app.struts.cve-2024-53677` (S2-067) |
| 10832 | 2.5.33 | `app.struts.cve-2024-53677` |
| 10833 | 6.4.0 (commons-fileupload 1.5) | `app.struts.cve-2024-53677` |

```sh
docker compose -f test/labs/struts-upload/compose.yaml up -d --build
python3 test/labs/struts-upload/validate.py
docker compose -f test/labs/struts-upload/compose.yaml down
```

The check (at `--level intrusive`) uploads a text file holding a random
marker through the site's multipart forms that post to a `.action` or
`.do` (Tomcat's `;jsessionid=` after it allowed), with each trick, the
saved name set to `../yw<random>.txt`:

- **S2-066:** the file sent under the input's name capitalized (`File`),
  with `fileFileName` alongside: the name isn't replaced by the file's
  base name. 2.5.33 fixed the case comparison.
- **S2-067:** the file under its own name, and the name through the OGNL
  key `top.fileFileName`. The old upload interceptor takes it in every
  release, 6.4.0 included: the fix is moving the application to the
  action file upload interceptor, which this sample doesn't use. There's
  no fixed release to show it against.

The marker is then asked for in the form action's directory and at the
root. The files stay.
