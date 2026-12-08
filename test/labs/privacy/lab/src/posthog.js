// PostHog with autocapture and session recording. Vulnerable: inputs
// unmasked in recordings (maskAllInputs: false). Safe: the defaults.
import posthog from 'posthog-js';

const L = window.LAB;
posthog.init('phc_lab0000000000000000000000000000000000000', {
  api_host: L.sink,
  autocapture: true,
  capture_pageview: true,
  persistence: 'memory',
  debug: new URLSearchParams(location.search).has('debug'),
  session_recording: L.safe ? {} : { maskAllInputs: false },
  // Recording, as the project's settings would turn it on.
  loaded: (ph) => ph.startSessionRecording(true),
});
