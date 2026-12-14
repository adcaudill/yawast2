// res.cookie encodes the value (encodeURIComponent); a hand-built header
// doesn't (vulnerable on purpose).
const express = require('express');
const app = express();
app.get('/', (req, res) => res.send('<html><head><title>Prefs</title></head><body><a href="/prefs?theme=dark">Dark</a> <a href="/raw?theme=dark">Dark (raw)</a></body></html>'));
app.get('/prefs', (req, res) => { res.cookie('theme', String(req.query.theme || 'light'), { httpOnly: true, sameSite: 'lax' }); res.send('<html><body>Saved</body></html>'); });
app.get('/raw', (req, res) => { res.setHeader('Set-Cookie', 'theme=' + String(req.query.theme || 'light') + '; Path=/; HttpOnly'); res.send('<html><body>Saved</body></html>'); });
app.listen(3000);
