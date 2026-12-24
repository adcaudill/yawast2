// Forms validated by jQuery Validation (its rules in script alone), Parsley
// (in data attributes), HTML, and a script that sends JSON. With
// VULNERABLE=1 the server takes what it's sent.
const express = require('express');
const session = require('express-session');
const vulnerable = process.env.VULNERABLE === '1';
const app = express();
app.use(express.urlencoded({extended: true}), express.json());
app.use(session({secret: 'lab-only', resave: false, saveUninitialized: true}));
for (const [at, dir] of [['jquery', 'jquery/dist'], ['validation', 'jquery-validation/dist'], ['parsley', 'parsleyjs/dist']]) {
  app.use('/lib/' + at, express.static('node_modules/' + dir));
}
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');
const page = (title, body) => `<!doctype html><html><head><title>${title}</title><script src="/lib/jquery/jquery.min.js"></script></head>
<body><nav><a href="/">Home</a> <a href="/bookings">Bookings</a> <a href="/events">Events</a> <a href="/cart">Cart</a></nav><h1>${title}</h1>${body}</body></html>`;
const int = (v, lo, hi) => /^-?\d+$/.test(v) && +v >= lo && +v <= hi;

app.get('/', (q, r) => r.send(page('Lab', `<ul><li><a href="/bookings/new">Book a table</a></li><li><a href="/events/new">Add an event</a></li>
<li><a href="/shop/lamp">A lamp</a></li><li><a href="/profile/edit">Your profile</a></li><li><a href="/rate">Rate us</a></li></ul>`)));

// jQuery Validation: nothing in the HTML says what the limits are.
const bookings = [];
const bookingForm = (v = {}, err = '') => page('Book a table', `<p class="problem">${esc(err)}</p><form id="b" method="post" action="/bookings">
<label>Guest <input name="guest" value="${esc(v.guest)}"></label> <label>Party <input name="party" value="${esc(v.party)}"></label>
<label>Table <input name="table_code" placeholder="T-12" value="${esc(v.table_code)}"></label> <button>Book</button></form>
<script src="/lib/validation/jquery.validate.min.js"></script><script src="/lib/validation/additional-methods.min.js"></script>
<script>$('#b').validate({rules: {guest: {required: true, maxlength: 40}, party: {required: true, digits: true, range: [1, 12]},
table_code: {required: true, pattern: /^T-\\d{2}$/}}});</script>`);
app.get('/bookings/new', (q, r) => r.send(bookingForm()));
app.post('/bookings', (q, r) => {
  const b = q.body;
  if (!vulnerable && !(b.guest && b.guest.length <= 40 && int(b.party, 1, 12) && /^T-\d{2}$/.test(b.table_code))) {
    return r.send(bookingForm(b, `A party of ${b.party} at ${b.table_code} is not possible: 1 to 12 guests.`));
  }
  bookings.push(b);
  r.redirect('/bookings');
});
app.get('/bookings', (q, r) => r.send(page('Bookings', '<table>' + bookings.map((b) =>
  `<tr><td>${esc(b.guest)}</td><td>${esc(b.party)}</td><td>${esc(b.table_code)}</td></tr>`).join('') + '</table>')));

// Parsley: the limits are in data attributes. The safe server brings the
// numbers within them.
const events = [];
app.get('/events/new', (q, r) => r.send(page('Add an event', `<form method="post" action="/events" data-parsley-validate>
<input name="title" data-parsley-length="[3, 50]" required><input name="seats" data-parsley-type="integer" data-parsley-range="[10, 200]" required>
<select name="kind" required><option value="">Choose</option><option>Concert</option><option>Lecture</option></select><button>Add</button></form>
<script src="/lib/parsley/parsley.min.js"></script>`)));
app.post('/events', (q, r) => {
  const e = {...q.body};
  if (!vulnerable) {
    e.title = String(e.title).slice(0, 50);
    e.seats = Math.min(200, Math.max(10, parseInt(e.seats, 10) || 10));
    if (!['Concert', 'Lecture'].includes(e.kind)) e.kind = 'Concert';
  }
  events.push(e);
  r.redirect('/events/' + events.length);
});
app.get('/events', (q, r) => r.send(page('Events', '<ul>' + events.map((e, i) => `<li><a href="/events/${i + 1}">${esc(e.title)}</a></li>`).join('') + '</ul>')));
app.get('/events/:n', (q, r) => {
  const e = events[q.params.n - 1];
  if (!e) return r.status(404).send(page('Not found', ''));
  r.send(page('Event', `<h2>${esc(e.title)}</h2><dl><dt>Kind</dt><dd>${esc(e.kind)}</dd><dt>Seats</dt><dd>${esc(e.seats)}</dd></dl>`));
});

// A shop: the price goes to the browser and back.
app.get('/shop/lamp', (q, r) => r.send(page('Lamp', `<p>$80.00</p><form method="post" action="/cart/add"><input type="hidden" name="item" value="lamp">
<input type="hidden" name="price" value="80.00"><input type="number" name="quantity" value="1" min="1" max="5"><button>Add to cart</button></form>`)));
app.post('/cart/add', (q, r) => {
  const cart = q.session.cart = q.session.cart || {n: 0, price: 80};
  const n = parseInt(q.body.quantity, 10) || 0;
  if (!vulnerable && (n < 1 || n > 5)) {
    q.session.message = `You can't buy ${n} lamps.`;
    return r.redirect('/cart');
  }
  cart.n += n;
  if (vulnerable) cart.price = parseFloat(q.body.price);
  r.redirect('/cart');
});
app.get('/cart', (q, r) => {
  const c = q.session.cart || {n: 0, price: 80}, m = q.session.message;
  delete q.session.message;
  r.send(page('Cart', `<p>${esc(m)}</p><table><tr><td>Lamp</td><td>$${c.price.toFixed(2)}</td><td>Quantity: ${c.n}</td><td>Total: $${(c.n * c.price).toFixed(2)}</td></tr></table>`));
});

// A record that's edited, with a field its user may not change.
const profile = {nickname: 'Lab', age: '30', plan: 'Free'};
app.get('/profile/edit', (q, r) => r.send(page('Edit profile', `<form method="post" action="/profile/edit"><input name="nickname" maxlength="20" value="${esc(profile.nickname)}">
<input type="number" name="age" min="16" max="110" value="${esc(profile.age)}"><input name="plan" readonly value="${esc(profile.plan)}"><button>Save</button></form>`)));
app.post('/profile/edit', (q, r) => {
  if (vulnerable) Object.assign(profile, q.body);
  else if (int(q.body.age, 16, 110) && q.body.nickname.length <= 20) { profile.nickname = q.body.nickname; profile.age = q.body.age; }
  r.redirect('/profile/edit');
});
app.get('/profile.json', (q, r) => r.json(profile));

// A script that sends JSON to the API below.
app.get('/rate', (q, r) => r.send(page('Rate us', `<form id="r"><input id="comment"><input id="stars" type="number"><button type="submit">Send rating</button><p id="e"></p></form>
<script>$('#r').on('submit', function (ev) { ev.preventDefault(); var n = +$('#stars').val();
if (!(n >= 1 && n <= 5)) { $('#stars').addClass('error'); $('#e').text('One to five stars'); return; } $('#stars').removeClass('error');
fetch('/api/ratings', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({comment: $('#comment').val(), stars: n})}); });</script>`)));
const store = {ratings: [], rooms: []};
app.post('/api/ratings', (q, r) => {
  if (!vulnerable && !(q.body.stars >= 1 && q.body.stars <= 5)) return r.status(400).json({error: 'stars: 1 to 5'});
  r.status(201).json({id: store.ratings.push(q.body), ...q.body});
});
app.post('/api/rooms', (q, r) => {
  const b = q.body;
  // Refused with a 200, as some APIs do, and the input sent back.
  if (!vulnerable && !(String(b.label).length <= 30 && b.beds >= 1 && b.beds <= 4 && ['open', 'closed'].includes(b.state))) return r.json({success: false, input: b, message: 'Not a valid room'});
  const id = store.rooms.push(b);
  r.status(201).json({id, ...b});
});
app.get('/api/rooms/:id', (q, r) => { const o = store.rooms[q.params.id - 1]; o ? r.json({id: +q.params.id, ...o}) : r.status(404).json({error: 'none'}); });
app.get('/openapi.json', (q, r) => r.json({openapi: '3.0.0', info: {title: 'Lab', version: '1'}, paths: {'/api/rooms': {post: {summary: 'Add a room',
  requestBody: {content: {'application/json': {schema: {type: 'object', properties: {label: {type: 'string', maxLength: 30},
    beds: {type: 'integer', minimum: 1, maximum: 4}, state: {type: 'string', enum: ['open', 'closed']}}}}}}, responses: {201: {description: 'Added'}}}}}}));
app.listen(3000);
