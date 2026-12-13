package auth_test

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// tokenScript writes a shell script that prints body (a printf format,
// given the run's number), counting its runs in a file beside it.
func tokenScript(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell scripts")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "token.sh")
	script := fmt.Sprintf(`#!/bin/sh
n=$(cat "%[1]s/count" 2>/dev/null || echo 0)
n=$((n+1))
echo $n > "%[1]s/count"
echo "a secret on stderr: hunter2-stderr" >&2
printf '%[2]s' "$n"
`, dir, body)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { //nolint:gosec // a test script, run by the test
		t.Fatal(err)
	}
	return path
}

// tokenAPI accepts the tokens in header (after prefix) that accept says
// are good, counting each token's uses.
type tokenAPI struct {
	mu   sync.Mutex
	uses map[string]int
}

func (a *tokenAPI) check(header, prefix string, maxUses int) func(*http.Request) bool {
	a.uses = map[string]int{}
	return func(r *http.Request) bool {
		tok, ok := strings.CutPrefix(r.Header.Get(header), prefix)
		if !ok || !strings.HasPrefix(tok, "cmd-token-") {
			return false
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if maxUses > 0 && a.uses[tok] >= maxUses {
			return false
		}
		a.uses[tok]++
		return true
	}
}

func (a *tokenAPI) tokens() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.uses)
}

func commandAccount(run ...string) *authcfg.Account {
	return &authcfg.Account{Name: "cli", Command: &authcfg.Command{Run: run}}
}

// The command's output is the bearer token: what's behind it is crawled
// and tested, and the token is redacted.
func TestLoginCommand(t *testing.T) {
	t.Parallel()
	api := &tokenAPI{}
	srv := guardedApp(t, api.check("Authorization", "Bearer ", 0))
	rep := scanAs(t, srv.URL+"/", commandAccount(tokenScript(t, `cmd-token-%s\n`)))
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["method"] != "command" {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
	f := enginetest.Find(rep, "inject.sqli")
	if len(f) != 1 {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	if a := strings.Join(f[0].Evidence.Request.Headers["Authorization"], ""); a != "[redacted]" {
		t.Errorf("Authorization in evidence: %q", a)
	}
}

// JSON output (as cloud CLIs print), in a header of the account's choosing
// without a prefix.
func TestLoginCommandJSON(t *testing.T) {
	t.Parallel()
	api := &tokenAPI{}
	srv := guardedApp(t, api.check("X-Auth-Token", "", 0))
	acct := commandAccount(tokenScript(t, `{"accessToken": "cmd-token-%s", "expires_in": 3600}`))
	acct.Command.Header = "X-Auth-Token"
	rep := scanAs(t, srv.URL+"/", acct)
	if len(enginetest.Observations(rep, "auth.session")) != 1 || len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
}

// A token that stops working is replaced by running the command again.
func TestLoginCommandLost(t *testing.T) {
	t.Parallel()
	api := &tokenAPI{}
	srv := guardedApp(t, api.check("Authorization", "Bearer ", 3))
	rep := scanAs(t, srv.URL+"/", commandAccount(tokenScript(t, `cmd-token-%s`)))
	if rep.Incomplete != "" || api.tokens() < 2 || len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Fatalf("incomplete %q, tokens %d, findings %v\nnotes: %s", rep.Incomplete, api.tokens(), enginetest.RuleIDs(rep), notes(rep))
	}
}

// Failures say how the command ended, never what it wrote to stderr.
func TestLoginCommandFails(t *testing.T) {
	t.Parallel()
	srv := guardedApp(t, func(*http.Request) bool { return false })
	for _, tt := range []struct {
		acct *authcfg.Account
		want string
	}{
		{commandAccount("/bin/sh", "-c", "echo hunter2-stderr >&2; exit 3"), "failed (exit status 3)"},
		{commandAccount("yawast-no-such-command"), "wasn't found"},
		{commandAccount("/bin/sh", "-c", "true"), "printed nothing"},
		{commandAccount("/bin/sh", "-c", "printf 'a\\nb'"), "more than one line"},
		{commandAccount("/bin/sh", "-c", `echo '{"expires_in": 5}'`), "without access_token"},
		{&authcfg.Account{Name: "cli", Command: &authcfg.Command{Run: []string{"/bin/sh", "-c", "sleep 5"}, Timeout: 200e6}}, "didn't finish within 200ms"},
	} {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX shell")
		}
		rep := scanAs(t, srv.URL+"/", tt.acct)
		if n := notes(rep); !strings.Contains(n, tt.want) || strings.Contains(n, "hunter2") {
			t.Errorf("%v: %s", tt.acct.Command.Run, n)
		}
	}
}
