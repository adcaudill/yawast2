#!/usr/bin/env python3
"""Sets up OpenEMR 5.0.1 (patch 6) as a small practice: a patient with an
encounter, a document, and a problem on the list."""
import http.cookiejar
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:10971"
PASSWORD = "Scan-pass-12345"


SQL = """
INSERT INTO patient_data (id,pid,pubpid,fname,lname,DOB,sex,date,providerID,street,city)
  VALUES (1,1,'1','Jane','Roe','1980-01-02','Female',NOW(),1,'1 Main Street','Springfield');
INSERT INTO form_encounter (id,date,reason,facility,facility_id,pid,encounter,pc_catid,provider_id)
  VALUES (1,NOW(),'Checkup','Clinic',3,1,1,5,1);
INSERT INTO forms (id,date,encounter,form_name,form_id,pid,user,groupname,authorized,deleted,formdir)
  VALUES (1,NOW(),1,'New Patient Encounter',1,1,'admin','Default',1,0,'newpatient');
INSERT INTO documents (id,type,size,date,url,mimetype,owner,foreign_id,docdate,list_id,storagemethod)
  VALUES (1,'file_url',11,NOW(),'file:///var/www/localhost/htdocs/openemr/sites/default/documents/1/note.txt','text/plain',1,1,CURDATE(),0,0);
INSERT INTO categories_to_documents (category_id,document_id) VALUES (3,1);
INSERT INTO lists (id,date,type,title,begdate,pid,user,activity) VALUES (1,NOW(),'medical_problem','Asthma',NOW(),1,'admin',1);
"""
COMPOSE = ["docker", "compose", "-f", os.path.join(os.path.dirname(os.path.abspath(__file__)), "compose.yaml"), "exec", "-T"]


class Session:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def get(self, target):
        return self.send(urllib.request.Request(BASE + target))

    def post(self, target, data):
        return self.send(urllib.request.Request(BASE + target, urllib.parse.urlencode(data, doseq=True).encode()))

    def send(self, req):
        try:
            with self.opener.open(req, timeout=60) as r:
                return r.status, r.geturl(), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, req.full_url, e.read().decode("utf-8", "replace")

    def login(self):
        self.get("/interface/login/login.php?site=default")
        body = self.post("/interface/main/main_screen.php?auth=login&site=default", {
            "new_login_session_management": 1, "authProvider": "Default", "authUser": "admin", "clearPass": PASSWORD,
            "languageChoice": 1})[2]
        return "login_screen.php?error" not in body and "authUser" not in body


def sql(statements):
    return subprocess.run(COMPOSE + ["db", "mysql", "-uroot", "-plab", "openemr", "-N"], input=statements.encode(), check=True,
                          capture_output=True).stdout.decode()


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
    sql(SQL)
    subprocess.run(COMPOSE + ["app", "sh", "-c", "cd sites/default/documents && mkdir -p 1 && echo 'A lab note' > 1/note.txt && chown -R apache 1"],
                   check=True)
    print(s.get("/interface/patient_file/summary/demographics.php?set_pid=1")[0], "a patient, an encounter, and a document")


if __name__ == "__main__":
    main()
