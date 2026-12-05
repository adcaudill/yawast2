---
impact: >-
  Links on your trusted domain send users to a site of the attacker's choice:
  phishing pages that look like yours, malware downloads, or, in OAuth and
  single sign-on flows, a host that receives users' tokens.
---
The application redirects to a URL taken from a parameter (`?next=`,
`?url=`, `?returnTo=`) without checking where it points. yawast confirms a
redirect to a host of its choosing, by the `Location` header, a meta refresh,
or script.

## How to fix it

Redirect only to paths on your own site, or to an allowlist of hosts:

```python
from urllib.parse import urlparse
target = request.args.get("next", "/")
u = urlparse(target)
if u.scheme or u.netloc or not target.startswith("/") or target.startswith("//"):
    target = "/"
```

Watch for `//evil.example` and `/\evil.example`, which browsers treat as
other hosts. Better, pass an identifier (`?next=orders`) and map it to a path.
