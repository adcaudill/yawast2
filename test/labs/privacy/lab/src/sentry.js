// Sentry with the default breadcrumbs. The page calls its API with the
// session token in the URL's path (Sentry filters well-known parameter
// names, such as access_token, but not paths). Vulnerable: breadcrumbs keep
// the URL. Safe: beforeBreadcrumb drops it.
import * as Sentry from '@sentry/browser';

const L = window.LAB;
const sink = new URL(L.sink);
Sentry.init({
  dsn: `${sink.protocol}//labpublickey@${sink.host}/1`,
  sendDefaultPii: !L.safe,
  beforeBreadcrumb: L.safe ? (b) => {
    if (b.data && typeof b.data.url === 'string') b.data.url = b.data.url.replace(/\/sessions\/[^/]+/, '/sessions/[token]');
    return b;
  } : undefined,
});

let token = localStorage.getItem('access_token');
if (!token) {
  token = document.body.dataset.token;
  localStorage.setItem('access_token', token);
}
fetch('/api/sessions/' + encodeURIComponent(token) + '/me')
  .then((r) => r.json())
  .then((me) => {
    document.getElementById('me').textContent = me.name;
    Sentry.setUser(L.safe ? { id: me.id } : { id: me.id, email: me.email });
  });
