# Gotenberg lab

Gotenberg (a document conversion API, no authentication as it ships) from
the official images, for `apps.gotenberg`.

| Port | Gotenberg | Expected |
|---|---|---|
| 10817 | 8.30.1 | `app.gotenberg.cve-2026-40281` |
| 10818 | 8.31.0 | nothing (400) |

```sh
docker compose -f test/labs/gotenberg/compose.yaml up -d
python3 test/labs/gotenberg/validate.py
docker compose -f test/labs/gotenberg/compose.yaml down
```

The metadata write (`/forms/pdfengines/metadata/write`) hands each value
to ExifTool as a line of its arguments, newlines and all. The check sends
a one-page PDF (its bytes in the check) with a `Title` of `yw`, a
newline, and `-Title<${PDFVersion;$_="yawast".(a*b)}` for random a and
b: ExifTool's `${TAG;expression}` runs the Perl, which only multiplies,
and the returned PDF's title is `yawast<the product>`. Gotenberg keeps no
files, so nothing is stored. 8.31.0 refuses the value ("At least one PDF
engine cannot process the requested metadata").
