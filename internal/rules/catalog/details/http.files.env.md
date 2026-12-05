---
impact: >-
  An attacker reads the application's configuration: database passwords, API
  keys, signing secrets, and cloud credentials, which often give direct access
  to data and infrastructure.
---
The site serves a `.env` file (environment variables for the application),
usually because the project directory is the web root.

## How to fix it

Serve only a public directory (`public/`, `dist/`, `static/`), not the project
root, and block dotfiles at the web server:

```nginx
location ~ /\.(?!well-known) { deny all; }
```

Rotate every secret the file contained, and check access logs for earlier
downloads.
