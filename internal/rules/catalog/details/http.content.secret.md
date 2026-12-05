---
impact: >-
  Anyone who loads the page or script gets a working credential: depending on
  the service, they can read or change data, send email or payments in your
  name, or run up costs on your account.
---
A response contains a credential that grants access on its own (an API
token, a private key, a connection string with a password), usually because a
server-side secret was built into client-side code or left in a source map.
The finding shows the value masked, and its type.

## How to fix it

Revoke and rotate the credential first: it has been public for as long as
the page has been served. Then keep secrets on the server: client-side code
should call your backend, which holds the key. Check your build: tools such
as Vite and webpack inline environment variables (`import.meta.env`,
`process.env`) into bundles, and only variables meant to be public should be
exposed to client code. Remove source maps from production, or upload them
privately to your error-reporting service.
