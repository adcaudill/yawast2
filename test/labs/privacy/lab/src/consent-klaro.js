// Klaro, which draws its notice after the page has loaded.
import 'klaro/dist/klaro.css';
import * as klaro from 'klaro/dist/klaro-no-css';

// Loads the tracker the banner holds back.
const track = () => {
  if (window.tracked) return;
  window.tracked = true;
  document.body.append(Object.assign(document.createElement('script'), { src: '/js/mixpanel.js' }));
};
klaro.setup({
  acceptAll: true,
  translations: { zz: { privacyPolicyUrl: '/privacy' }, en: { purposes: { analytics: 'Analytics' } } },
  services: [{ name: 'mixpanel', title: 'Mixpanel', purposes: ['analytics'], callback: (consent) => { if (consent) track(); } }],
});
