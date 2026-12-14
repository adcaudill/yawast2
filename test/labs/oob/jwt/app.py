# A site that signs its session as an RS256 JWT, its header's jku naming
# its own key set. /account verifies a token with the key set the token's
# jku names (PyJWKClient on the token's own header): vulnerable on purpose.
# /safe/account verifies with the site's own key set, whatever jku says.
import json
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, make_response, request
from jwt import PyJWK, PyJWKClient
from jwt.algorithms import RSAAlgorithm

app = Flask(__name__)
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWK = json.loads(RSAAlgorithm.to_jwk(KEY.public_key()))
JWK.update({"kid": "site-1", "use": "sig", "alg": "RS256"})
OWN_JWKS = "http://127.0.0.1:8000/.well-known/jwks.json"


def page(title, body):
    return f"<html><head><title>{title}</title></head><body><h1>{title}</h1>{body}</body></html>"


@app.route("/")
def index():
    token = jwt.encode({"sub": "alice", "exp": int(time.time()) + 86400}, KEY, algorithm="RS256",
                       headers={"kid": "site-1", "jku": OWN_JWKS})
    resp = make_response(page("Acme", '<a href="/account">Account</a> <a href="/safe/account">Account (safe)</a>'))
    resp.set_cookie("auth", token, httponly=True, samesite="Lax")
    return resp


@app.route("/.well-known/jwks.json")
def jwks():
    return {"keys": [JWK]}


def claims(verify):
    token = request.cookies.get("auth", "")
    try:
        return verify(token)
    except Exception:
        return None


@app.route("/account")
def account():
    def verify(token):
        key = PyJWKClient(jwt.get_unverified_header(token)["jku"]).get_signing_key_from_jwt(token)
        return jwt.decode(token, key.key, algorithms=["RS256"])
    c = claims(verify)
    return page("Account", f"<p>Signed in as {c['sub']}</p>") if c else (page("Sign in", "<p>Please sign in.</p>"), 401)


@app.route("/safe/account")
def safe_account():
    c = claims(lambda token: jwt.decode(token, PyJWK(JWK).key, algorithms=["RS256"]))
    return page("Account", f"<p>Signed in as {c['sub']}</p>") if c else (page("Sign in", "<p>Please sign in.</p>"), 401)
