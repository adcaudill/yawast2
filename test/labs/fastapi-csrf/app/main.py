"""A shop whose cart is kept by a session cookie; the page adds to it with
a JSON request. FastAPI before 0.65.2 reads the JSON whatever the content
type (CVE-2021-32677), so another site's form (text/plain) adds to it."""
import secrets

from fastapi import Cookie, FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI()
carts: dict = {}

PAGE = """<!doctype html><html><head><title>Shop</title></head><body><div id="app"></div>
<script src="/app.js"></script></body></html>"""

# The page is drawn by its script, as an application's is.
SCRIPT = """const app = document.getElementById('app');
app.innerHTML = '<h1>Shop</h1><p id="cart">Cart: loading</p>';
fetch('/api/cart', {method: 'POST', headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({item: 'apple', qty: 1})})
  .then(r => r.json()).then(j => { document.getElementById('cart').textContent = 'Added ' + j.added; });
"""


class Item(BaseModel):
    item: str
    qty: int


@app.get("/", response_class=HTMLResponse)
def home(response: Response, session: str = Cookie(None)):
    if not session:
        response.set_cookie("session", secrets.token_hex(16), httponly=True)
    return PAGE


@app.get("/app.js")
def script():
    return Response(SCRIPT, media_type="application/javascript")


@app.post("/api/cart")
def add(it: Item, session: str = Cookie(None)):
    if not session:
        raise HTTPException(status_code=401, detail="no session")
    carts.setdefault(session, []).append(it.item)
    return {"added": it.item, "qty": it.qty}
