// Patterns that backtrack, the way apps write them, each with a linear
// twin. V8's regex engine (Irregexp) backtracks, and Node runs it on the
// event loop: while one match runs, the server answers nothing else.
const express = require("express");
const app = express();
app.use(express.urlencoded({ extended: false }));

const patterns = {
  // The email pattern from the OWASP Validation Regex Repository.
  email: /^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$/,
  emailSafe: /^[^@\s]+@[^@\s]+\.[a-z]{2,}$/,
  name: /^(\w+\s?)*$/,
  nameSafe: /^\w+(?:\s\w+)*$/,
  phone: /^(\d+[\s-]?)*$/,
  phoneSafe: /^\d+(?:[\s-]\d+)*$/,
  quoted: /^"(?:\\.|[^"])*"$/,
  quotedSafe: /^"(?:\\.|[^"\\])*"$/,
};
const answer = (re, v) => (re.test(String(v ?? "")) ? "valid" : "invalid");

app.get("/", (req, res) => res.send(`<!doctype html><title>ReDoS lab: Node</title>
<h1>Node</h1>
<form action="/signup"><input name="email" value="alice@example.com"><button>Sign up</button></form>
<form action="/signup-safe"><input name="email" value="alice@example.com"><button>Sign up (safe)</button></form>
<form action="/search"><input name="q" value="alice"><button>Search</button></form>
<form action="/search-safe"><input name="q" value="alice"><button>Search (safe)</button></form>
<form action="/phone"><input name="number" value="555-0100"><button>Check</button></form>
<form action="/phone-safe"><input name="number" value="555-0100"><button>Check (safe)</button></form>
<form action="/quote"><input name="text" value='"hello"'><button>Quote</button></form>
<form action="/quote-safe"><input name="text" value='"hello"'><button>Quote (safe)</button></form>
<form action="/profile" method="post"><input name="name" value="alice smith"><button>Save</button></form>
<form action="/profile-safe" method="post"><input name="name" value="alice smith"><button>Save (safe)</button></form>`));

const get = (path, re, param) => app.get(path, (req, res) => res.send(answer(re, req.query[param])));
get("/signup", patterns.email, "email");
get("/signup-safe", patterns.emailSafe, "email");
get("/search", patterns.name, "q");
get("/search-safe", patterns.nameSafe, "q");
get("/phone", patterns.phone, "number");
get("/phone-safe", patterns.phoneSafe, "number");
get("/quote", patterns.quoted, "text");
get("/quote-safe", patterns.quotedSafe, "text");
app.post("/profile", (req, res) => res.send(answer(patterns.name, req.body.name)));
app.post("/profile-safe", (req, res) => res.send(answer(patterns.nameSafe, req.body.name)));
app.listen(8000);
