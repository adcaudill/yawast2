// Blind template injection: the name goes into a template's source,
// rendered for an email nothing shows. Vulnerable on purpose.
const express = require('express');
const nunjucks = require('nunjucks');
const ejs = require('ejs');
const pug = require('pug');
const app = express();
const thanks = "<p>Thanks, we'll email you.</p>";
const name = (req) => String(req.query.name || 'Alice');
const quietly = (f) => { try { f(); } catch (e) {} };
app.get('/', (req, res) => res.send('<ul><li><a href="/nunjucks?name=Alice">Nunjucks</a></li><li><a href="/ejs?name=Alice">EJS</a></li>' +
  '<li><a href="/pug?name=Alice">Pug</a></li><li><a href="/safe/nunjucks?name=Alice">Nunjucks (safe)</a></li></ul>'));
app.get('/nunjucks', (req, res) => { quietly(() => nunjucks.renderString('Hello ' + name(req), {})); res.send(thanks); });
app.get('/ejs', (req, res) => { quietly(() => ejs.render('Hello ' + name(req), {})); res.send(thanks); });
app.get('/pug', (req, res) => { quietly(() => pug.render('p Hello ' + name(req), {})); res.send(thanks); });
app.get('/safe/nunjucks', (req, res) => { nunjucks.renderString('Hello {{ name }}', { name: name(req) }); res.send(thanks); });
app.listen(3000);
