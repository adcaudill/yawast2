# Image processors lab

vulhub's ImageMagick images behind its upload page (`index.php`, MIT: an
upload measured with `identify`), for `http.upload`'s image-command and
image-fetch probes, and a self-hosted interactsh-server answering the
lab's DNS (`*.oast.example.com`) for the latter.

| Port | Processor | Expected (`http.upload.image-command`, keyed by CVE) |
|---|---|---|
| 10878 | interactsh-server (token `lab-only-oob-token`) | |
| 10870 | ImageMagick 6.9.2-10 (Ghostscript 9.26) | CVE-2016-3714, CVE-2019-6116; with `--oob`, `http.upload.image-fetch` (CVE-2016-3718) |
| 10866 | ImageMagick 7.0.8-10, Ghostscript 9.23 | CVE-2018-16509, CVE-2018-19475, CVE-2019-6116 |
| 10867 | Ghostscript 9.25 | CVE-2018-19475 |
| 10868 | Ghostscript 9.26 | CVE-2019-6116 |
| 10869 | ImageMagick 7.1.0-49, Ghostscript 9.56.1 | nothing |

```sh
docker compose -f test/labs/image-processors/compose.yaml up -d
python3 test/labs/image-processors/validate.py
docker compose -f test/labs/image-processors/compose.yaml down
```

The probe (at `--level intrusive`) uploads, named `.png`, each CVE's
public proof with its command changed to `sleep n`, timed against
controls: an MVG whose fill URL closes the quote of ImageMagick's
delegate command (ImageTragick), and three PostScript documents that
leave Ghostscript's sandbox and open a `%pipe%` device. Processors read
both by their content, whatever the name. `identify` reads the file twice
here, so the delays come out doubled, which the timing confirmation
handles. Each document is uploaded under one name throughout its
confirmation, so it counts once against the endpoint's creation budget
(`httpx.SameRecord`); before that, three confirmations used most of the
budget and the last was held.

With `--oob`, the image-fetch probe uploads an MVG (named `.png`) whose
fill is `url(http://<out-of-band host>/…)`: ImageMagick before 6.9.3-10
and 7.0.1-1 fetches it (CVE-2016-3718), and the lookup is the finding.
