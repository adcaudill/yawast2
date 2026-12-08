// Segment. Vulnerable: the card number goes into an event. Safe: only
// the payment method.
import { AnalyticsBrowser } from '@segment/analytics-next';

const L = window.LAB;
const sink = new URL(L.sink);
const analytics = AnalyticsBrowser.load({
  writeKey: 'labwritekey0000000000',
  cdnSettings: { integrations: { 'Segment.io': { apiKey: 'labwritekey0000000000', apiHost: sink.host + '/v1', protocol: sink.protocol.replace(':', '') } } },
});
analytics.page();
document.querySelectorAll('input').forEach((el) => el.addEventListener('change', () => {
  const props = { method: 'card' };
  if (!L.safe) props[el.name] = el.value;
  analytics.track('Payment Details Entered', props);
}));
