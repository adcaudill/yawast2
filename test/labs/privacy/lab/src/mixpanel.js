// Mixpanel. Vulnerable: the email address goes into an event. Safe: not.
import mixpanel from 'mixpanel-browser';

const L = window.LAB;
mixpanel.init('labtoken00000000000000', { api_host: L.sink, persistence: 'localStorage', track_pageview: true, batch_requests: false });
document.querySelectorAll('input').forEach((el) => el.addEventListener('change', () => {
  mixpanel.track('Newsletter Signup Started', L.safe ? { source: 'footer' } : { source: 'footer', [el.name]: el.value });
}));
