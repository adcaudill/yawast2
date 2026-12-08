// Datadog RUM with session replay. Vulnerable: defaultPrivacyLevel
// "allow" records what is typed. Safe: "mask-user-input".
import { datadogRum } from '@datadog/browser-rum';

const L = window.LAB;
datadogRum.init({
  applicationId: '00000000-0000-4000-8000-000000000000',
  clientToken: 'publab000000000000000000000000000',
  site: 'datadoghq.com',
  service: 'lab',
  proxy: L.sink + '/dd',
  sessionSampleRate: 100,
  sessionReplaySampleRate: 100,
  trackUserInteractions: true,
  defaultPrivacyLevel: L.safe ? 'mask-user-input' : 'allow',
});
datadogRum.startSessionReplayRecording({ force: true });
