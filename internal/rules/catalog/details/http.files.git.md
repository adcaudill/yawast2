---
impact: >-
  An attacker can download the repository: the application's full source code
  and history, which often includes credentials, API keys, and internal
  details committed at some point, and makes finding other flaws much easier.
---
The site serves its `.git` directory, usually because the site was deployed
with `git clone` or `git pull` into the web root. Tools can rebuild the whole
repository from these files, even without directory listings.

## How to fix it

Deploy build artifacts rather than a checkout, or keep `.git` outside the web
root. Block dotfiles at the web server as a safety net:

```nginx
location ~ /\.(?!well-known) { deny all; }
```

Then assume everything in the repository's history is public: rotate any
credentials that were ever committed.
