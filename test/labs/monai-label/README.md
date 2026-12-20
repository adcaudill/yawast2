# MONAI Label lab

MONAI Label from PyPI (CPU-only PyTorch 2.8, `pydicom` below 3 for
0.8.5's DICOM dependency), serving its radiology sample app over an empty
studies folder with authentication off (its default), built from `app/`
for the machine's own platform, for `apps.monai-label`
(CVE-2026-133968). The images are large (a few GB) and take a while to
build.

| Port | MONAI Label | Expected (at `--level intrusive`) |
|---|---|---|
| 10933 | 0.8.5 | `app.monai-label.cve-2026-133968` |
| 10934 | 0.8.6 | nothing |

```sh
docker compose -f test/labs/monai-label/compose.yaml up -d --build
python3 test/labs/monai-label/validate.py
docker compose -f test/labs/monai-label/compose.yaml down
```

Before 0.8.6, `PUT /datastore/image` (and `/datastore/label`) names the
stored file after the `image` parameter as given: `../tmp/x` writes
`/tmp/x.nii.gz`. The check uploads a marker named
`labels/../yawast-<random>`, whose climb resolves back into the studies
folder, so nothing lands outside it: 0.8.5 answers with the id as given
(`../` kept), 0.8.6 with the base name. The image is deleted after (by
the id the server gave), and nothing is left in either.
