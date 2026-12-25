#!/usr/bin/env python3
"""Sets up Dolibarr 7.0.5 as a small company would: the common modules on, and a
few records in each, made through the application's own forms."""
import http.cookiejar
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:10961"
PASSWORD = "Scan-pass-12345"
MODULES = ["Societe", "Product", "Service", "Stock", "Propale", "Commande", "Facture", "Banque", "Fournisseur", "Tax",
           "Adherent", "ExpenseReport", "Holiday", "Export", "Accounting", "Agenda", "Projet", "Categorie", "Contrat", "Ficheinter"]


# An invoice with a payment, and one to post to the accounts.
SQL = """
INSERT INTO llx_facture (rowid,facnumber,entity,fk_soc,datec,datef,fk_statut,total,tva,total_ttc,type,fk_user_author)
  VALUES (1,'FA2612-0001',1,1,NOW(),CURDATE(),1,10,2,12,0,1);
INSERT INTO llx_facturedet (rowid,fk_facture,fk_product,description,qty,subprice,total_ht,total_tva,total_ttc,tva_tx)
  VALUES (1,1,1,'Widget',1,10,10,2,12,20);
INSERT INTO llx_paiement (rowid,entity,datec,datep,amount,fk_paiement,fk_user_creat,statut) VALUES (1,1,NOW(),CURDATE(),12,4,1,0);
INSERT INTO llx_paiement_facture (fk_paiement,fk_facture,amount) VALUES (1,1,12);
"""


def sql(statements):
    compose = os.path.join(os.path.dirname(os.path.abspath(__file__)), "compose.yaml")
    subprocess.run(["docker", "compose", "-f", compose, "exec", "-T", "db", "mysql", "-udoli", "-plab", "dolibarr"],
                   input=statements.encode(), check=True)


class Session:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def get(self, target, headers=None):
        return self.send(urllib.request.Request(BASE + target, headers=headers or {}))

    def post(self, target, data):
        return self.send(urllib.request.Request(BASE + target, urllib.parse.urlencode(data).encode(), {"Referer": BASE + target}))

    def send(self, req):
        try:
            with self.opener.open(req, timeout=60) as r:
                return r.status, r.geturl(), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, req.full_url, e.read().decode("utf-8", "replace")

    def login(self, user="admin"):
        body = self.get("/")[2]
        token = re.search(r'name="token" value="([^"]*)"', body)
        body = self.post("/index.php?mainmenu=home", {"token": token.group(1) if token else "", "loginfunction": "loginfunction",
                                                     "username": user, "password": PASSWORD})[2]
        return "logout.php" in body


def main():
    s = Session()
    for _ in range(60):
        try:
            if s.login():
                break
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(3)
    else:
        sys.exit("couldn't sign in")
    s.post("/admin/company.php", {"action": "update", "nom": "Lab Company", "country_id": "4", "currency": "EUR", "town": "Madrid"})
    for m in MODULES:
        code = s.get("/admin/modules.php?action=set&value=mod" + m + "&mode=common")[0]
        if code != 200:
            print("module", m, code)
    for name, client, supplier in (("Acme", 1, 0), ("Globex", 1, 0), ("Initech", 0, 1)):
        s.post("/societe/card.php", {"action": "add", "name": name, "client": client, "fournisseur": supplier, "status": 1,
                                     "code_client": -1, "code_fournisseur": -1, "country_id": 1, "address": "1 Main Street",
                                     "town": "Paris", "email": name.lower() + "@example.com"})
    for ref in ("P-1", "P-2"):
        s.post("/product/card.php", {"action": "add", "type": 0, "ref": ref, "label": "Widget " + ref, "statut": 1, "statut_buy": 1,
                                     "price": 10, "price_base_type": "HT", "tva_tx": 20, "desiredstock": 5, "seuil_stock_alerte": 1})
    s.post("/adherents/type.php", {"action": "add", "label": "Standard", "subscription": 1, "vote": 1})
    s.post("/user/card.php", {"action": "add", "lastname": "Alice", "firstname": "A", "login": "alice", "password": PASSWORD,
                              "employee": 1, "admin": 0, "entity": 1, "email": "alice@example.com"})
    s.post("/projet/card.php", {"action": "add", "ref": "PJ-1", "title": "Move", "socid": 1, "public": 1, "status": 1})
    sql(SQL)
    for t in ("/societe/list.php", "/product/list.php", "/adherents/type.php", "/user/index.php", "/projet/list.php"):
        code, _, body = s.get(t)
        print(t, code, [n for n in ("Acme", "Initech", "P-1", "Standard", "alice", "PJ-1") if n in body])


if __name__ == "__main__":
    main()
