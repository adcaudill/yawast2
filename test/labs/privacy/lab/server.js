// The lab's site: pages using real analytics, session replay, and error
// reporting libraries, each sending to the sink (another host). Each page
// has a twin under /safe/ that configures its library correctly.
const crypto = require('node:crypto');
const express = require('express');

const SINK = process.env.SINK || 'http://localhost:8891';
const app = express();
const rand = (n) => crypto.randomBytes(n).toString('base64url');
const jwt = () => [
  Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url'),
  Buffer.from(JSON.stringify({ sub: '1001', name: 'Alice Anderson', exp: 4102444800, jti: rand(8) })).toString('base64url'),
  rand(32),
].join('.');
// One token for the session, as a real site has: with one per page load,
// /account and its twin, opened at once, each stored its own.
const session = jwt();

const page = (title, safe, body, scripts) => `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title>
<script>window.LAB = ${JSON.stringify({ safe, sink: SINK })};</script></head>
<body${body.attrs || ''}><h1>${title}${safe ? ' (safe)' : ''}</h1>${body.html}<p><a href="/">Home</a></p>${scripts}</body></html>`;
const js = (name) => `<script src="/js/${name}.js"></script>`;

const pages = {
  // PostHog session recording: a sign-up form.
  signup: (safe) => page('Sign up', safe, { html: `<form>
    <label>Full name <input name="full_name" autocomplete="name"></label>
    <label>Email <input type="email" name="email"></label>
    <label>Phone <input type="tel" name="phone"></label>
    <label>Password <input type="password" name="password" autocomplete="new-password"></label>
    <button type="button">Create account</button></form>` }, js('posthog')),
  // GA4 (through a server container URL: the sink): a reset page with
  // its token in the URL.
  reset: (safe) => page('Choose a new password', safe, { html: '<p>Enter your new password below.</p>' },
    `<script async src="https://www.googletagmanager.com/gtag/js?id=G-LAB0000000"></script>
<script>window.dataLayer = window.dataLayer || []; function gtag(){dataLayer.push(arguments);} gtag('js', new Date());
gtag('config', 'G-LAB0000000', Object.assign({server_container_url: LAB.sink, send_page_view: true},
  LAB.safe ? {page_location: location.origin + location.pathname} : {}));</script>`),
  // Sentry: an account page calling its API with a token in the URL.
  account: (safe) => page('Your account', safe, { attrs: ` data-token="${session}"`, html: '<p>Signed in as <b id="me">…</b></p>' }, js('sentry')),
  // Segment: a payment form.
  checkout: (safe) => page('Checkout', safe, { html: `<form>
    <label>Card number <input name="card_number" autocomplete="cc-number"></label>
    <label>Name on card <input name="card_name" autocomplete="cc-name"></label>
    <button type="button">Pay</button></form>` }, js('segment')),
  // Datadog session replay: a medical intake form.
  intake: (safe) => page('Patient intake', safe, { html: `<form>
    <label>Date of birth <input name="dob" placeholder="MM/DD/YYYY"></label>
    <label>Current medications <input name="medications"></label>
    <label>Reason for visit (symptoms) <textarea name="symptoms"></textarea></label>
    <button type="button">Submit</button></form>` }, js('datadog')),
  // rrweb: a sign-in form whose password field is a text field styled to
  // look masked (the safe twin's is a password field).
  login: (safe) => page('Sign in', safe, { html: `<form>
    <label>Username <input name="username" autocomplete="username"></label>
    <label>Password <input name="password" ${safe ? 'type="password"' : 'type="text" style="-webkit-text-security: disc"'} autocomplete="current-password"></label>
    <button type="button">Sign in</button></form>` }, js('rrweb')),
  // Mixpanel: a newsletter form.
  newsletter: (safe) => page('Newsletter', safe, { html: `<form>
    <label>Email address <input type="email" name="email"></label>
    <button type="button">Subscribe</button></form>` }, js('mixpanel')),
};

// Real cookie banners, each holding Mixpanel (as configured on /newsletter)
// back until the visitor accepts: nothing is sent before. /consent/refuse
// has no button that accepts.
const banner = (tool) => page('Newsletter, after consent', false, { html: `<form>
    <label>Email address <input type="email" name="email"></label>
    <button type="button">Subscribe</button></form>` },
  `<link rel="stylesheet" href="/js/consent-${tool}.css">` + js('consent-' + tool));

app.use('/js', express.static('public/js'));
for (const tool of ['cookieconsent', 'klaro', 'vanilla', 'refuse']) app.get('/consent/' + tool, (req, res) => res.send(banner(tool)));
for (const [name, render] of Object.entries(pages)) {
  app.get('/' + name, (req, res) => res.send(render(false)));
  app.get('/safe/' + name, (req, res) => res.send(render(true)));
}
app.get('/api/sessions/:token/me', (req, res) => res.json({ id: 1001, name: 'Alice Anderson', email: 'alice@example.org' }));
app.get('/', (req, res) => {
  const link = (p, t) => `<li><a href="${p}">${t}</a></li>`;
  const list = (prefix) => '<ul>' + link(prefix + '/signup', 'Sign up') +
    link(prefix + '/reset?token=' + rand(24), 'Reset your password') + link(prefix + '/account', 'Account') +
    link(prefix + '/checkout', 'Checkout') + link(prefix + '/intake', 'Patient intake') +
    link(prefix + '/login', 'Sign in') + link(prefix + '/newsletter', 'Newsletter') + '</ul>';
  res.send(`<!doctype html><html><head><title>Privacy lab</title></head><body><h1>Privacy lab</h1>
<h2>As often configured</h2>${list('')}<h2>Configured to keep data private</h2>${list('/safe')}</body></html>`);
});
app.listen(8080);
