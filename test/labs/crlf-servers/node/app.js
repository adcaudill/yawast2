// An Express app that sends the visitor on to ?next=, as sign-in pages do.
// Node.js before 4.3.0 (and 5.6.0) put line breaks in header values as
// given (CVE-2016-2216).
var express = require('express');
var app = express();
app.get('/', function (req, res) { res.send('<html><body><a href="/go?next=/home">Continue</a></body></html>'); });
app.get('/home', function (req, res) { res.send('<html><body>Home</body></html>'); });
// Set as given (res.redirect would percent-encode it).
app.get('/go', function (req, res) { res.writeHead(302, {Location: req.query.next || '/'}); res.end(); });
app.listen(3000);
