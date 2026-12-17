"""A Flask app whose session key is "secret" (or SECRET_KEY): it keeps a
visitor's cart in the session cookie."""
import os
from flask import Flask, session

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "secret")


@app.route("/")
def index():
    session.setdefault("cart", [])
    return "<html><title>Shop</title><body><h1>Shop</h1><p>Your cart is empty.</p></body></html>"
