// A session replay of the site's own, built on rrweb, sent to a collector
// on another host. Vulnerable: inputs unmasked (and the password field is
// a text field styled to look masked). Safe: every input masked.
import { record } from 'rrweb';

const L = window.LAB;
const events = [];
record({ emit: (e) => events.push(e), maskAllInputs: L.safe });
const flush = () => {
  if (events.length) navigator.sendBeacon(L.sink + '/replay', JSON.stringify(events.splice(0)));
};
setInterval(flush, 2000);
addEventListener('pagehide', flush);
