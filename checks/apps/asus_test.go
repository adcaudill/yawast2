package apps

import (
	"bufio"
	"fmt"
	"net"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var asusTestToken = regexp.MustCompile(`asus_token=([^;]*)`)

// asusRouter answers as ASUS's httpd: answer is given for appGet.cgi's
// token. Go's own server refuses a request with a zero byte.
func asusRouter(t *testing.T, home string, answer func(token string) string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				line, _ := r.ReadString('\n')
				token, app := "", false
				for {
					h, err := r.ReadString('\n')
					if err != nil || strings.TrimSpace(h) == "" {
						break
					}
					if m := asusTestToken.FindStringSubmatch(h); m != nil {
						token = m[1]
					}
					app = app || strings.HasPrefix(h, "User-Agent: asusrouter")
				}
				body := home
				if strings.HasPrefix(line, "GET /appGet.cgi?hook=nvram_get(productid) ") && app {
					body = answer(token)
				}
				fmt.Fprintf(c, "HTTP/1.0 200 OK\r\nServer: httpd/2.0\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n%s", body)
			}()
		}
	}()
	return "http://" + l.Addr().String() + "/"
}

// TestASUS: a router that takes a token starting with a zero byte is
// reported; one that refuses it, one that tells anyone, and another
// server's page aren't.
func TestASUS(t *testing.T) {
	t.Parallel()
	const (
		home    = "<HTML><HEAD><script>top.location.href='/Main_Login.asp';</script></HEAD></HTML>"
		model   = "{\n\"productid\":\"GT-AC2900\"\n}\n"
		refused = "{\n\"error_status\":\"2\"\n}\n"
	)
	for _, c := range []struct {
		name, home string
		answer     func(string) string
		want       int
	}{
		{"vulnerable", home, func(token string) string {
			if strings.HasPrefix(token, "\x00") {
				return model
			}
			return refused
		}, 1},
		{"fixed", home, func(string) string { return refused }, 0},
		{"tells anyone", home, func(string) string { return model }, 0},
		{"another server", "<html></html>", func(string) string { return model }, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rep := enginetest.Run(t, asusRouter(t, c.home, c.answer), engine.Safe, recon.Root{}, ASUS{})
			if got := len(enginetest.Find(rep, ruleASUSSignIn)); got != c.want {
				t.Errorf("%d findings, want %d", got, c.want)
			}
		})
	}
}
