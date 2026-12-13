// An image proxy that returns what the URL returns, and a safe one that
// takes only its CDN's images.
const express = require('express');
const app = express();
app.get('/', (req, res) => res.send('<html><head><title>Image proxy</title></head><body><a href="/img?url=https://example.com/logo.png">Proxy</a> <a href="/safe/img?url=https://cdn.example.com/logo.png">Safe proxy</a></body></html>'));
app.get('/img', async (req, res) => {
  try {
    const r = await fetch(String(req.query.url || ''), { signal: AbortSignal.timeout(3000) });
    res.type(r.headers.get('content-type') || 'application/octet-stream').send(Buffer.from(await r.arrayBuffer()));
  } catch (e) { res.status(502).send('Bad gateway'); }
});
app.get('/safe/img', (req, res) => {
  const u = new URL(String(req.query.url || 'https://cdn.example.com/'), 'https://cdn.example.com/');
  if (u.protocol !== 'https:' || u.hostname !== 'cdn.example.com') return res.status(400).send('Only cdn.example.com');
  res.status(404).send('Not found');
});
app.listen(3000);
