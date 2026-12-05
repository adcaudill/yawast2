---
impact: >-
  An attacker who gets a user to open a crafted link runs their own script in
  that user's session on your site: they can read what the user sees, act as
  the user (change their email or password, make purchases), and steal tokens
  that scripts can reach.
---
The page writes the parameter's value into its HTML without encoding it for
where it lands, so markup or script in the value becomes part of the page.
yawast reports the context it confirmed (`html`, `attribute`, `raw-text` for
a script block, and so on) with a payload that breaks out of it.

## How to fix it

Encode output for its context, which templating engines do by default:
React, Vue, and Angular escape interpolated values, as do Jinja2, Django,
ERB, and Razor. The bugs come from bypassing that:

- `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `{% autoescape off %}`, `|safe`, `html_safe`, `@Html.Raw`;
- values written into `<script>` blocks or event-handler attributes, where HTML encoding is not enough: serialize data as JSON into a `data-` attribute or a `<script type="application/json">` block instead;
- user-supplied URLs in `href` or `src`: allow only `http:` and `https:` schemes.

A Content-Security-Policy without `'unsafe-inline'` (with nonces or hashes)
stops most injected scripts from running, as a second layer.
