#!/bin/sh
# Compares tls.clients' simulation with what the real clients negotiate:
# for each server in compose.yaml, yawast's simulated protocol and suite per
# client, then each client run against the server (as installed, or in
# Docker, as scripts/update-tls-clients.sh captures them), reading the
# negotiated protocol and suite from s_server's -www page. Usage, from the
# repository root, with the lab up: test/labs/tls-clients/validate.sh [yawast]
set -u
yawast=${1:-yawast}
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
chrome="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
# The OpenSSL name of each IANA suite name, to compare with s_server's.
openssl ciphers -stdname -V ALL:COMPLEMENTOFALL:@SECLEVEL=0 2>/dev/null | awk '{print $3, $5}' > "$tmp/names"
# Suites current OpenSSL builds no longer name.
echo "TLS_RSA_WITH_3DES_EDE_CBC_SHA DES-CBC3-SHA" >> "$tmp/names"

# negotiated CLIENT PORT: "TLSv1.3 TLS_AES_128_GCM_SHA256" (s_server's
# names), or "fail".
negotiated() {
	c=$1 p=$2 page="$tmp/page"
	: > "$page"
	case $c in
	chrome) "$chrome" --headless=new --disable-gpu --no-first-run --ignore-certificate-errors \
		--user-data-dir="$(mktemp -d)" --dump-dom "https://localhost:$p/" > "$page" 2>/dev/null ;;
	apple) swift -e "import Foundation
class D: NSObject, URLSessionDelegate { func urlSession(_ s: URLSession, didReceive c: URLAuthenticationChallenge, completionHandler h: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) { h(.useCredential, URLCredential(trust: c.protectionSpace.serverTrust!)) } }
let s = DispatchSemaphore(value: 0)
URLSession(configuration: .default, delegate: D(), delegateQueue: nil).dataTask(with: URL(string: \"https://localhost:$p/\")!) { d, _, _ in if let d = d { print(String(decoding: d, as: UTF8.self)) }; s.signal() }.resume()
_ = s.wait(timeout: .now() + 15)" > "$page" 2>/dev/null ;;
	node) NODE_TLS_REJECT_UNAUTHORIZED=0 node -e "require('https').get('https://localhost:$p/', r => r.pipe(process.stdout)).on('error', () => {})" > "$page" 2>/dev/null ;;
	go) cat > "$tmp/c.go" <<GO
package main

import ("crypto/tls"; "io"; "net/http"; "os")

func main() {
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if r, err := c.Get("https://localhost:$p/"); err == nil { _, _ = io.Copy(os.Stdout, r.Body) }
}
GO
		go run "$tmp/c.go" > "$page" 2>/dev/null ;;
	firefox) cat > "$tmp/ff.py" <<PY
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.firefox.launch()
    pg = b.new_page(ignore_https_errors=True)
    try:
        pg.goto("https://host.docker.internal:$p/", timeout=10000)
        print(pg.content())
    except Exception:
        pass
    b.close()
PY
		docker run --rm -v "$tmp/ff.py:/f.py:ro" mcr.microsoft.com/playwright/python:v1.55.0-noble \
			sh -c 'pip install -q --break-system-packages playwright==1.55.0 >/dev/null 2>&1; python /f.py' > "$page" 2>/dev/null ;;
	openssl101) docker run --rm ubuntu:14.04 sh -c "echo 'GET / HTTP/1.0' | openssl s_client -quiet -connect host.docker.internal:$p 2>/dev/null" > "$page" 2>/dev/null ;;
	openssl111) docker run --rm ubuntu:20.04 sh -c "apt-get -qq update && apt-get -qq install -y curl >/dev/null && curl -sk https://host.docker.internal:$p/" > "$page" 2>/dev/null ;;
	openssl30) docker run --rm ubuntu:22.04 sh -c "apt-get -qq update && apt-get -qq install -y curl >/dev/null && curl -sk https://host.docker.internal:$p/" > "$page" 2>/dev/null ;;
	python) docker run --rm python:3.13-slim python -c "
import ssl, urllib.request
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
try: print(urllib.request.urlopen('https://host.docker.internal:$p/', context=c, timeout=10).read().decode())
except Exception: pass" > "$page" 2>/dev/null ;;
	java*) v=${c#java}; docker run --rm eclipse-temurin:$v-jdk sh -c "mkdir -p /c && cd /c && cat > C.java <<'J'
import javax.net.ssl.*; import java.security.cert.X509Certificate;
public class C { public static void main(String[] a) throws Exception {
  TrustManager[] t = { new X509TrustManager() { public void checkClientTrusted(X509Certificate[] c, String s) {} public void checkServerTrusted(X509Certificate[] c, String s) {} public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; } } };
  SSLContext x = SSLContext.getInstance(\"TLS\"); x.init(null, t, null); HttpsURLConnection.setDefaultSSLSocketFactory(x.getSocketFactory());
  HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);
  try { java.io.InputStream in = new java.net.URL(\"https://host.docker.internal:$p/\").openStream(); int b; while ((b = in.read()) != -1) System.out.write(b); System.out.flush(); } catch (Exception e) {}
} }
J
javac C.java 2>/dev/null && java C" > "$page" 2>/dev/null ;;
	esac
	# OpenSSL 1.0.1 names TLS 1.0 "TLSv1/SSLv3".
	line=$(grep -m1 "^New, " "$page" | sed 's/^New, //; s/, Cipher is / /; s#^TLSv1/SSLv3 #TLSv1 #')
	echo "${line:-fail}"
}

for p in 9461 9462 9463 9464 9465; do
	"$yawast" tls "127.0.0.1:$p" --checks 'tls.config,tls.clients' --format json --output "$tmp/sim.json" >/dev/null 2>&1
	python3 -I - "$tmp/sim.json" > "$tmp/sim" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
for o in r.get("observations", []):
    if o["kind"] == "tls.clients":
        for k, v in o["data"].items(): print(k, v)
PY
	while read -r id sim; do
		case $id in java8|java11|java17|java21|chrome|apple|node|go|firefox|openssl101|openssl111|openssl30|python) ;; *) continue ;; esac
		real=$(negotiated "$id" "$p")
		# The simulation, in s_server's terms.
		case $sim in
		"can't connect"*) want=fail ;;
		*) ver=$(echo "$sim" | cut -d, -f1 | sed 's/TLS /TLSv/; s/SSL 3.0/SSLv3/'); suite=$(echo "$sim" | cut -d, -f2 | tr -d ' ')
			[ "$ver" = "TLSv1.0" ] && ver=TLSv1
			name=$(awk -v s="$suite" '$1 == s {print $2}' "$tmp/names" | head -1)
			want="$ver ${name:-$suite}" ;;
		esac
		mark=ok
		[ "$want" = "$real" ] || mark=MISMATCH
		printf '%s %-10s %-8s sim: %-45s real: %s\n' "$p" "$id" "$mark" "$want" "$real"
	done < "$tmp/sim"
done
