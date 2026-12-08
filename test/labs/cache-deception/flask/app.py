# Flask with its signed-cookie session: /account greets the visitor.
import secrets

from flask import Flask, session

app = Flask(__name__)
app.secret_key = "cache-lab-not-secret"


def visitor():
    session.setdefault("visitor", "visitor-" + secrets.token_hex(3))
    return session["visitor"]


@app.get("/")
def index():
    visitor()
    return '<!doctype html><title>Shop</title><link rel="stylesheet" href="/static/app.css"><h1>Shop</h1><a href="/account">Your account</a>'


@app.get("/account")
def account():
    return (f'<!doctype html><title>Account</title><link rel="stylesheet" href="/static/app.css"><h1>Your account</h1>'
            f'<p>Signed in as {visitor()}</p><p>Card ending 4242, balance $1,234.56</p>')
