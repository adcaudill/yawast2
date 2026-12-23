// vanilla-cookieconsent (orestbida's CookieConsent 3).
import 'vanilla-cookieconsent/dist/cookieconsent.css';
import * as CookieConsent from 'vanilla-cookieconsent';

// Loads the tracker the banner holds back.
const track = () => {
  if (window.tracked) return;
  window.tracked = true;
  document.body.append(Object.assign(document.createElement('script'), { src: '/js/mixpanel.js' }));
};
CookieConsent.run({
  onConsent: () => { if (CookieConsent.acceptedCategory('analytics')) track(); },
  categories: { necessary: { enabled: true, readOnly: true }, analytics: {} },
  language: { default: 'en', translations: { en: {
    consentModal: { title: 'We use cookies', description: 'To measure how the site is used.', acceptAllBtn: 'Accept all', acceptNecessaryBtn: 'Reject all', showPreferencesBtn: 'Manage preferences' },
    preferencesModal: { title: 'Preferences', acceptAllBtn: 'Accept all', acceptNecessaryBtn: 'Reject all', savePreferencesBtn: 'Save', sections: [{ title: 'Analytics', linkedCategory: 'analytics' }] },
  } } },
});
