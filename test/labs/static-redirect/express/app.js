// serve-static as Express apps use it: a directory of files, served at the
// root. Its directory redirect (/docs to /docs/) is CVE-2015-1164's.
const http = require('http');
const serveStatic = require('serve-static');
const serve = serveStatic(__dirname + '/public');
http.createServer((req, res) => serve(req, res, () => { res.statusCode = 404; res.end('Not found'); })).listen(3000);
