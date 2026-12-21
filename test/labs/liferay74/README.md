# Liferay Portal 7.4 lab

Liferay Portal 7.4 from Liferay's images, for `apps.liferay`.

| Port | Liferay | Expected |
|---|---|---|
| 10959 | 7.4.3.18 GA18 | `app.liferay.cve-2024-25608`, `app.liferay.cve-2025-4388`, `app.liferay.cve-2025-4576` |
| 10960 | 7.4.3.19 GA19 | `app.liferay.cve-2025-4388`, `app.liferay.cve-2025-4576` |
| 10961 | 7.4.3.132 GA132 | `app.liferay.cve-2025-4576` |

```sh
python3 test/labs/liferay74/validate.py   # starts each server in turn, a few minutes each
docker compose -f test/labs/liferay74/compose.yaml down
```

Together the three don't fit in Docker's default VM (8 GB): uncapped,
7.4.3.18 took 5.5 GB and the others were killed. So the compose file caps
each heap at 2.5 GB (1.5 GB wasn't enough for a first start), and
`validate.py` runs one server at a time.

- **CVE-2024-25608**: `/html/common/forward_jsp.jsp?FORWARD_URL=http://<random>.invalid%EF%BF%BD@<host>`.
  7.4.3.18 redirects to `http://<random>.invalid?@<host>`, another host;
  7.4.3.19 to `/c`.
- **CVE-2025-4388**: `/o/marketplace-app-manager-web/icon.jsp?iconURL=https:///"><yw…>`:
  the element is in the page unescaped through 7.4.3.131.
- **CVE-2025-4576**: `/o/blogs-web/blogs/entry_cover_image_caption.jsp?coverImageURL="><yw…>`,
  the same. 7.4.3.132 is the last Community Edition image, and it's still
  affected (the fix is past 7.4.3.133), so there's no fixed build to
  compare.

The reflections open an element named for a random marker, not a script.
GET requests only.
