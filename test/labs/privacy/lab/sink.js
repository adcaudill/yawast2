// The sink: stands in for every vendor's collection endpoint (another
// host than the site), answering what their libraries expect. Nothing is
// kept.
const express = require('express');
const app = express();

app.use((req, res, next) => {
  res.set('Access-Control-Allow-Origin', req.get('Origin') || '*');
  res.set('Access-Control-Allow-Credentials', 'true');
  res.set('Access-Control-Allow-Headers', req.get('Access-Control-Request-Headers') || '*');
  res.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    console.log(req.method, req.originalUrl.slice(0, 120), body.length);
    if (process.env.DEBUG) console.log('  ' + body.toString('latin1').slice(0, 4000).replace(/[^\x20-\x7e\n]/g, '.'));
  });
  next();
});
// PostHog's scripts (the session recorder), as its servers serve them.
app.use(/^\/static\/[^/]+/, express.static('node_modules/posthog-js/dist'));
// PostHog's flags and remote configuration: recording on.
const posthogConfig = {
  sessionRecording: { endpoint: '/s/', recorderVersion: 'v2' },
  supportedCompression: ['gzip', 'gzip-js'],
  featureFlags: {}, featureFlagPayloads: {}, errorsWhileComputingFlags: false,
  autocapture_opt_out: false, capturePerformance: false, heatmaps: false, surveys: false, toolbarParams: {}, siteApps: [],
};
app.all(/^\/(?:decide|flags)\/?/, (req, res) => res.json(posthogConfig));
app.get(/^\/array\/[^/]+\/config/, (req, res) => res.json(posthogConfig));
app.all(/.*/, (req, res) => res.json({ status: 1 }));
app.listen(8080);
