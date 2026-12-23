# Privacy lab

A site using real analytics, session replay, and error reporting libraries
(from npm, bundled with esbuild), for validating `privacy.leaks`. Each page
has the mistake that makes it send something it shouldn't, as often seen;
its twin under `/safe/` configures the same library to keep the data private.
Every library is pointed at the sink, which stands in for the vendors on
another host (`localhost`, where the site is `127.0.0.1`) and keeps
nothing: what the lab sends never reaches a vendor. (GA4's script is loaded
from Google; what it collects goes to the sink, as a server-side container
URL.)

| Page | Library | The mistake | The safe twin |
|---|---|---|---|
| `/signup` | PostHog 1.457 (autocapture, session recording) | `maskAllInputs: false` | the defaults (inputs masked) |
| `/reset?token=` | GA4 (gtag.js) | the page view sends the URL, token included | `page_location` without the query |
| `/account` | Sentry 11.24 | the page calls `/api/sessions/<token>/me`; breadcrumbs keep the URL (and `setUser` an email) | `beforeBreadcrumb` drops the token |
| `/checkout` | Segment (analytics-next 1.84) | the card number goes into a `track` call | only the payment method |
| `/intake` | Datadog RUM 7.19, session replay | `defaultPrivacyLevel: "allow"` | `"mask-user-input"` |
| `/login` | rrweb 2.4, to a collector of the site's own | inputs unmasked, the password a text field styled to look masked | every input masked, a password field |
| `/newsletter` | Mixpanel 2.87 | the email address goes into a `track` call | not |

Under `/consent/` are pages that hold Mixpanel back, as on `/newsletter`,
until the visitor accepts a cookie banner. Nothing links to them.

| Page | Banner |
|---|---|
| `/consent/vanilla` | vanilla-cookieconsent 3.3 |
| `/consent/cookieconsent` | cookieconsent 3.1 (Osano's open-source one), opt-in |
| `/consent/klaro` | Klaro 0.7, drawn after the page has loaded |
| `/consent/refuse` | the lab's own, with only "Reject all" and "Cookie settings" |

## Running it

```sh
docker compose -f test/labs/privacy/compose.yaml up -d --build
python3 test/labs/privacy/probe.py "$(which yawast)"
docker compose -f test/labs/privacy/compose.yaml down
```

`probe.py` scans the site from its home page, and each safe twin on its
own (so it is certainly visited), then each `/consent/` page, and compares the findings with
[expected.json](expected.json). It needs Chrome or Chromium. `DEBUG=1
docker compose up -d` makes the sink print what it receives.

## What it showed

| page | found | in |
|---|---|---|
| `/signup` | email, name, phone (personal data) | PostHog's recording: gzip → JSON `$snapshot_data[].data.text` |
| `/reset` | the reset token (secret), held | GA4's `/g/collect`: parameter `dl` → the page's URL → `token` |
| `/account` | the token from the browser's storage (secret), held | Sentry's envelope: JSON `breadcrumbs[].data.url` |
| `/checkout` | card number (sensitive), name on card (personal) | Segment's `/v1/t`: JSON `properties.card_number` |
| `/intake` | medications and symptoms (sensitive), date of birth (personal) | Datadog's replay segment: zlib → JSON records |
| `/login` | password (credential), username (personal) | rrweb's events: JSON `[].data.text` |
| `/newsletter` | email (personal) | Mixpanel's `/track`: form `data` → base64 → JSON `properties.email` |

The three real banners are accepted, and the email address is then found on
its way to Mixpanel; yawast 0.16, which left banners alone, found nothing
there. `/consent/refuse` can't be accepted, and the scan's notes say so.

The hosted consent tools can't be run here. Accepting was tried once on
their vendors' own home pages, from the US (December 2026): OneTrust,
Didomi, Axeptio, CookieYes, HubSpot, Termly, TrustArc, and CookieScript
were accepted. Osano's showed a notice with nothing to accept, and
Usercentrics', Cookiebot's, and Sourcepoint's showed no banner to a US
visitor: those, and the other tools named in `internal/browser/consent.go`,
are matched by their documented markup only.

The safe twins send to the same vendors, and yawast finds nothing in what
they send. "Held" requests carried the scan's own secrets: they were
answered in the browser and never left.

- PostHog drops everything when the browser looks automated (its bot
  filter reads the user agent, `navigator.webdriver`, and the client
  hints), so would other libraries: the check hides `navigator.webdriver`
  and the HeadlessChrome client hint, and keeps yawast's user agent.
- PostHog masks password fields even with `maskAllInputs: false`: the
  sign-up's password isn't sent, and isn't reported.
- Sentry 11 filters well-known parameter names from breadcrumb URLs
  (`access_token`, `password`, ...): a token in `?access_token=` isn't
  sent, which is why the lab's is in the path.
- PostHog's session recorder is loaded from its host (the sink serves the
  package's own), and recording is started by the page, as a project's
  settings would.
