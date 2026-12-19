// st, as its README shows it: a directory mounted at the root.
const http = require('http');
const st = require('st');
const mount = st({path: __dirname + '/public', url: '/', index: 'index.html', cache: false});
http.createServer((req, res) => { if (!mount(req, res)) { res.statusCode = 404; res.end('Not found'); } }).listen(3000);
