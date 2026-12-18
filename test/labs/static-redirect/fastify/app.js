// fastify-static with redirect: true, as its README shows it: a directory
// asked for without its slash is redirected (CVE-2021-22963's redirect).
const path = require('path');
const fastify = require('fastify')();
fastify.register(require('fastify-static'), {root: path.join(__dirname, 'public'), redirect: true});
fastify.listen(3000, '0.0.0.0');
