// cookieconsent 3 (Osano's open-source banner), as an opt-in.
import 'cookieconsent/build/cookieconsent.min.css';
import 'cookieconsent';

// Loads the tracker the banner holds back.
const track = () => {
  if (window.tracked) return;
  window.tracked = true;
  document.body.append(Object.assign(document.createElement('script'), { src: '/js/mixpanel.js' }));
};
const check = function () { if (this.hasConsented()) track(); };
window.cookieconsent.initialise({ type: 'opt-in', onInitialise: check, onStatusChange: check });
