# SAML lab

A SAML 2.0 identity provider and six service providers, for `auth.saml`.
The IdP (`idp.py`, lxml and signxml) answers an AuthnRequest sent with the
HTTP-Redirect binding with a sign-in form, then posts a response to the
service provider's assertion consumer service (HTTP-POST binding), its
assertion signed (enveloped, exclusive C14N, RSA-SHA256) with a key the
`keys` service makes when the lab starts.

| Port | Service provider | Its flaw | Expected |
|---|---|---|---|
| 9731 | the IdP | – | – |
| 9732 | `sp.py`, `MODE=nosig` | never verifies the signature | `auth.saml.signature-not-verified` |
| 9733 | `sp.py`, `MODE=keyinfo` | verifies with the certificate in the response's KeyInfo | `auth.saml.untrusted-key` |
| 9734 | `sp.py`, `MODE=xsw` | verifies the signature, then reads the first assertion | `auth.saml.signature-wrapping` |
| 9735 | `sp.py`, `MODE=comment` | reads the NameID with lxml's `.text`, which stops at a comment | `auth.saml.comment-truncation` |
| 9736 | `sp.py`, `MODE=replay` | keeps no record of the assertions it took | `auth.saml.replay` |
| 9737 | `sp_fixed.py`, OneLogin's python3-saml, strict, recording assertion IDs | – | nothing |

Each `sp.py` mode has only its own flaw: the others check the signature with
the IdP's certificate, read the signed assertion (by ID), read the NameID's
whole text, and refuse an assertion ID they've seen. Each service provider
shows "Signed in as <NameID>" on `/` once signed in, and counts the responses
posted to its ACS at `/stats`.

The user is `alice@lab.test` / `alice-pass`.

```sh
docker compose -f test/labs/saml/compose.yaml up -d --build
YAWAST_LOGIN_PASSWORD=alice-pass yawast scan http://127.0.0.1:9734/ --level intrusive \
  --checks recon.root,auth.login,auth.saml --login-user alice@lab.test --login-url http://127.0.0.1:9734/login
python3 test/labs/saml/validate.py   # all six at once; needs Chrome or Chromium
docker compose -f test/labs/saml/compose.yaml down -v
```

`validate.py` checks each service provider reports its own flaw, exactly,
the python3-saml one nothing, and the forgeries reached each ACS.
