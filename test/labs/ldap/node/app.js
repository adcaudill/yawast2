// Express and ldapjs: a user by uid or first name; errors are returned as
// JSON. /safe/ builds the filter from ldapjs's filter objects, which escape.
const express = require('express');
const ldap = require('ldapjs');
const { OrFilter, EqualityFilter } = require('@ldapjs/filter');
const app = express();

function search(filter, res) {
  const c = ldap.createClient({ url: 'ldap://openldap:389' });
  c.on('error', () => {});
  c.bind('cn=admin,dc=example,dc=org', 'admin-lab-password', (err) => {
    if (err) return res.status(500).json({ error: err.message });
    c.search('ou=people,dc=example,dc=org', { filter, scope: 'sub', attributes: ['cn', 'mail'] }, (err, s) => {
      if (err) { c.unbind(); return res.status(400).json({ error: `${err.name}: ${err.message}` }); }
      const out = [];
      s.on('searchEntry', (e) => out.push(Object.fromEntries(e.pojo.attributes.map((a) => [a.type, a.values[0]]))));
      s.on('error', (e) => { c.unbind(); res.status(400).json({ error: `${e.name}: ${e.message}` }); });
      s.on('end', () => { c.unbind(); res.json({ users: out }); });
    });
  });
}

app.get('/', (req, res) => res.send('<html><body><h1>Users</h1><ul><li><a href="/user?name=alice">alice</a></li><li><a href="/safe/user?name=alice">alice (safe)</a></li></ul></body></html>'));
app.get('/user', (req, res) => {
  const n = String(req.query.name || '');
  let f;
  try { f = ldap.parseFilter(`(|(uid=${n})(givenName=${n}))`); } catch (e) { return res.status(400).json({ error: `${e.name}: ${e.message}` }); }
  search(f, res);
});
app.get('/safe/user', (req, res) => {
  const n = String(req.query.name || '');
  search(new OrFilter({ filters: [new EqualityFilter({ attribute: 'uid', value: n }), new EqualityFilter({ attribute: 'givenName', value: n })] }), res);
});
app.listen(3000);
