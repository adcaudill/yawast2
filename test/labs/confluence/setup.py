#!/usr/bin/env python3
"""Walks a fresh Confluence's setup wizard: Atlassian's published 3-hour
timebomb license for testing Confluence Data Center (read from their
developer page, or a file given with --key), non-clustered, the lab's
PostgreSQL database, an empty site, internal users, and an admin account
(admin / lab-only-password). Pass base URL and database name pairs, e.g.
setup.py http://127.0.0.1:10980=c850 http://127.0.0.1:10981=c853."""
import html, http.cookiejar, re, sys, urllib.parse, urllib.request

TIMEBOMB = "https://developer.atlassian.com/platform/marketplace/timebomb-licenses-for-testing-server-apps/"


def timebomb_key():
    page = urllib.request.urlopen(urllib.request.Request(TIMEBOMB, headers={"User-Agent": "Mozilla/5.0"}), timeout=60).read().decode(errors="ignore")
    i = page.rfind("10 user Confluence Data Center license")
    return html.unescape(re.search(r'<code class="bash">(.*?)</code>', page[i:], re.S).group(1)).strip()


args = sys.argv[1:]
if args[:1] == ["--key"]:
    key, args = open(args[1]).read().strip(), args[2:]
else:
    key = timebomb_key()
base = ""
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
state = {'url': base, 'page': ''}
def get(p):
    r = op.open(urllib.parse.urljoin(base, p), timeout=300); state['url'] = r.geturl(); state['page'] = r.read().decode(errors='ignore'); return state['page']
def post(action, data):
    r = urllib.request.Request(urllib.parse.urljoin(state['url'], action), data=urllib.parse.urlencode(data).encode(),
                               headers={'Referer': state['url'], 'X-Atlassian-Token': 'no-check'})
    resp = op.open(r, timeout=900); state['url'] = resp.geturl(); state['page'] = resp.read().decode(errors='ignore'); return state['page']
def tok(): return re.search(r'name="atl_token" value="([^"]+)"', state['page']).group(1)
def title(): return (re.findall(r'<title>([^<]*)', state['page']) or ['?'])[0].strip()
def show():
    print('AT', state['url'], '|', title())
    for f in re.findall(r'<form.*?</form>', state['page'], re.S):
        print('FORM', re.findall(r'<form[^>]*>', f)[0][:160])
        for i in re.findall(r'<(?:input|select|button)[^>]*>', f): print('  ', re.sub(r'\s+',' ',i)[:170])
    for e in re.findall(r'class="[^"]*(?:error|aui-message-error)[^"]*"[^>]*>(.*?)</', state['page'], re.S)[:3]:
        print('ERR', re.sub(r'\s+',' ',re.sub('<[^>]+>','',e))[:200])
def walk(base_url, db):
    global base
    base = base_url
    get('/')
    for _ in range(12):
        t, u = title(), state['url']
        print('STEP', u.rsplit('/',1)[-1], '|', t)
        if 'license' in t.lower():
            post('dosetuplicense.action', {'confLicenseString': key, 'atl_token': tok(), 'setupTypeCustom': 'Next'})
        elif 'get apps' in t.lower():  # Confluence 7: no extra apps
            post('doselectbundle.action', {'pluginKeys': '', 'atl_token': tok(), 'setup-next-button': 'Next'})
        elif 'deployment type' in t.lower():
            post('setupcluster.action', {'atl_token': tok(), 'isClusteringEnabled': 'true', 'newCluster': 'skipCluster'})
        elif 'set up your database' in t.lower():
            post('setupdbtype.action', {'atl_token': tok(), 'dbConfigInfo.databaseType': 'postgresql', 'dbConfigInfo.simple': 'true',
                 'dbConfigInfo.hostname': 'postgres', 'dbConfigInfo.port': '5432', 'dbConfigInfo.databaseName': db,
                 'dbConfigInfo.userName': 'confluence', 'dbConfigInfo.password': 'lab-only-password', 'database': 'postgresql',
                 'setup-next-button': 'Next'})
        elif 'load content' in t.lower():
            post('setupdata.action', {'atl_token': tok(), 'contentChoice': 'blank', 'dbchoiceSelect': 'Empty Site'})
        elif 'user management' in t.lower():
            post('setupusermanagementchoice.action', {'atl_token': tok(), 'userManagementChoice': 'internal',
                 'internal': 'Manage users and groups within Confluence'})
        elif 'administrator account' in t.lower():
            post('setupadministrator.action', {'atl_token': tok(), 'username': 'admin', 'fullName': 'Lab Admin',
                 'email': 'admin@lab.invalid', 'password': 'lab-only-password', 'confirm': 'lab-only-password',
                 'setup-next-button': 'Next'})
        elif 'setup successful' in t.lower() or 'dashboard' in t.lower() or '/setup/' not in u:
            print('DONE', u, '|', t); break
        else:
            show(); break


for a in args:
    url, db = a.split("=")
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    walk(url.rstrip("/"), db)
