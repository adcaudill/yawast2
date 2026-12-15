#!/usr/bin/env bash
# Captures the ClientHellos of the TLS clients this machine has, for the
# client simulation (internal/tlsprobe/data/clients.json): each connects to
# scripts/tlsclients, which records what it offers. A client that isn't
# installed is skipped. Run on Linux, macOS, and Windows (Git Bash) by
# .github/workflows/update-tls-clients.yml, which merges what each captured;
# locally, scripts/update-tls-clients.sh captures and merges in one step.
#
#   scripts/capture-tls-clients.sh OUTDIR
#
# Linux: Chrome, Firefox, Java (JAVA_HOME_<v>_X64, as GitHub's runners set
# them), the system's OpenSSL (curl) and Python, Node.js, Go, and, with
# Docker, OpenSSL 1.0.1 and 1.1.1. macOS: Safari's stack (URLSession).
# Windows: Edge, and SChannel (Windows PowerShell, as .NET Framework and
# other Windows clients use it).
set -u
out=${1:?usage: capture-tls-clients.sh OUTDIR}
mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
exe=""
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) os=windows exe=.exe ;; Darwin) os=macos ;; *) os=linux ;; esac
go build -o "$tmp/tlsclients$exe" ./scripts/tlsclients || exit 1
port=18450
ok=0
failed=""
# report LINE: to the log, and to the job's summary on GitHub Actions.
report() {
	echo "$1"
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "- $1" >> "$GITHUB_STEP_SUMMARY"; fi
}

# capture ID NAME COMMAND: runs COMMAND (with the server's port in $PORT)
# and keeps the profile it sent.
capture() {
	local id=$1 name=$2 cmd=$3
	port=$((port + 1))
	export PORT=$port
	"$tmp/tlsclients$exe" -listen "127.0.0.1:$port" -id "$id" -name "$name" -out "$out/$id.json" -wait 120s &
	local pid=$!
	sleep 1
	bash -c "$cmd" >/dev/null 2>&1 &
	local cpid=$!
	if wait "$pid"; then
		ok=$((ok + 1))
		report "captured $id: $name"
	else
		failed="$failed $id"
		report "**not captured: $id** ($name); its last profile is kept"
		# A warning annotation on the run, so a failure isn't only in the log.
		if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::warning title=TLS client not captured::$id ($name)"; fi
	fi
	kill "$cpid" 2>/dev/null
	wait "$cpid" 2>/dev/null
}

# A browser loads the page headless; it waits until killed.
browse() { echo "\"$1\" --headless=new --disable-gpu --no-first-run --user-data-dir=\"\$(mktemp -d)\" https://localhost:\$PORT/ & sleep 15; kill \$!"; }

case $os in
linux)
	if c=$(command -v google-chrome || command -v chromium); then
		capture chrome "Chrome $("$c" --version | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)" "$(browse "$c")"
	fi
	if command -v firefox >/dev/null; then
		capture firefox "Firefox $(firefox --version | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)" \
			'p=$(mktemp -d); firefox --headless --profile "$p" --screenshot "$p/s.png" https://localhost:$PORT/ & sleep 20; kill $!'
	fi
	cat > "$tmp/C.java" <<'J'
public class C { public static void main(String[] a) throws Exception {
	try { new java.net.URL("https://localhost:" + System.getenv("PORT") + "/").openStream(); } catch (Exception e) {}
} }
J
	for v in 21 17 11 8; do
		h=$(printenv "JAVA_HOME_${v}_X64" || true)
		if [ -z "$h" ]; then
			# Not installed (the runners dropped Java 8): in Docker.
			command -v docker >/dev/null || continue
			capture "java$v" "Java $v (Temurin, HttpsURLConnection)" \
				"docker run --rm --network host -e PORT -v '$tmp:/c:ro' eclipse-temurin:$v-jdk sh -c 'mkdir -p /o && javac -d /o /c/C.java && java -cp /o C'"
			continue
		fi
		mkdir -p "$tmp/j$v" && "$h/bin/javac" -d "$tmp/j$v" "$tmp/C.java" &&
			capture "java$v" "Java $v ($("$h/bin/java" -version 2>&1 | head -1 | grep -oE '"[^"]+"' | tr -d '"'))" "'$h/bin/java' -cp '$tmp/j$v' C"
	done
	if command -v curl >/dev/null; then
		capture openssl "OpenSSL $(openssl version | awk '{print $2}') (curl, $(. /etc/os-release && echo "$PRETTY_NAME"))" 'curl -sk https://localhost:$PORT/'
	fi
	if command -v python3 >/dev/null; then
		capture python "Python $(python3 -c 'import platform; print(platform.python_version())') (urllib, $(python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'))" \
			"python3 -c 'import os, urllib.request
try: urllib.request.urlopen(\"https://localhost:\" + os.environ[\"PORT\"] + \"/\", timeout=10)
except Exception: pass'"
	fi
	if command -v docker >/dev/null; then
		capture openssl30 "OpenSSL 3.0 (Ubuntu 22.04, curl)" \
			"docker run --rm --network host -e PORT ubuntu:22.04 sh -c 'apt-get -qq update && apt-get -qq install -y curl >/dev/null && curl -sk https://localhost:\$PORT/'"
		capture openssl111 "OpenSSL 1.1.1 (Ubuntu 20.04, curl)" \
			"docker run --rm --network host -e PORT ubuntu:20.04 sh -c 'apt-get -qq update && apt-get -qq install -y curl >/dev/null && curl -sk https://localhost:\$PORT/'"
		capture openssl101 "OpenSSL 1.0.1 (Ubuntu 14.04)" \
			"docker run --rm --network host -e PORT ubuntu:14.04 sh -c 'echo | openssl s_client -connect localhost:\$PORT -servername example.com'"
	fi
	;;
macos)
	capture apple "Safari and Apple platforms (URLSession, macOS $(sw_vers -productVersion))" \
		"swift -e 'import Foundation; let s = DispatchSemaphore(value: 0); URLSession.shared.dataTask(with: URL(string: \"https://localhost:\" + ProcessInfo.processInfo.environment[\"PORT\"]! + \"/\")!) { _, _, _ in s.signal() }.resume(); _ = s.wait(timeout: .now() + 15)'"
	;;
windows)
	edge="/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
	if [ -x "$edge" ]; then
		capture edge "Edge $(powershell -NoProfile -Command "(Get-Item '$(cygpath -w "$edge")').VersionInfo.ProductVersion" | tr -d '\r')" "$(browse "$edge")"
	fi
	capture schannel "Windows SChannel ($(powershell -NoProfile -Command '(Get-CimInstance Win32_OperatingSystem).Caption' | tr -d '\r'), .NET Framework)" \
		'powershell -NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 https://localhost:\$env:PORT/ } catch {}"'
	;;
esac

# Everywhere: Node.js and Go, as installed.
if command -v node >/dev/null && [ "$os" = linux ]; then
	capture node "Node.js $(node --version)" "node -e 'require(\"https\").get(\"https://localhost:\" + process.env.PORT + \"/\").on(\"error\", () => {})'"
fi
if [ "$os" = linux ]; then
	cat > "$tmp/goclient.go" <<'GO'
package main

import (
	"net/http"
	"os"
)

func main() { _, _ = http.Get("https://localhost:" + os.Getenv("PORT") + "/") }
GO
	(cd "$tmp" && go build -o goclient goclient.go) && capture go "Go $(go env GOVERSION | sed 's/^go//') (net/http)" "'$tmp/goclient'"
fi
report "$ok clients captured on $os${failed:+; not captured:$failed}"
[ "$ok" -gt 0 ]
