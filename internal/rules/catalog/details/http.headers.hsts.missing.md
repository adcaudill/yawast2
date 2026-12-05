---
impact: >-
  Users who type your address, or follow an `http://` link, first connect over
  plain HTTP; an attacker on their network (public Wi-Fi, a compromised router)
  can intercept that request and keep them on an unencrypted copy of the site
  (SSL stripping), reading and changing everything.
---
`Strict-Transport-Security` tells browsers to use HTTPS for your site for a
period of time, so after the first visit they never connect over plain HTTP.

## How to fix it

Send it on every HTTPS response:

```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

```javascript
// Express, with helmet
app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));
```

Make sure every subdomain serves HTTPS before adding `includeSubDomains`.
To protect first visits too, add `preload` and submit the domain at
hstspreload.org, once you're sure HTTPS is permanent: removal from the list
is slow.
