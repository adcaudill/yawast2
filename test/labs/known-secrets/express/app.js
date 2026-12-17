// Express with express-session, cookie-parser's signed cookies, and
// cookie-session, all signed with SECRET (the documentation's "keyboard
// cat" by default).
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cookieSession = require('cookie-session');

const secret = process.env.SECRET || 'keyboard cat';
const app = express();
app.use(cookieParser(secret));
app.use('/cart', cookieSession({ name: 'cart', keys: [secret] }));
app.use(session({ secret, resave: false, saveUninitialized: true }));

app.get('/', (req, res) => {
  res.cookie('pref', 'dark', { signed: true });
  res.send('<html><title>Shop</title><body><h1>Shop</h1><a href="/cart">Cart</a></body></html>');
});
app.get('/cart', (req, res) => {
  req.session.items = req.session.items || [];
  res.send('<html><body>Your cart is empty.</body></html>');
});
app.listen(3000);
