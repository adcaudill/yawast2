package apps

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var (
	liteLLMTestSleep = regexp.MustCompile(`^Bearer yawast' \|\| \(SELECT pg_sleep\((\d+)\)\) \|\| '$`)
	liteLLMTestStdio = regexp.MustCompile(`"transport":"stdio","command":"sleep","args":\["(\d+)"\]`)
)

// liteLLMServer is a LiteLLM proxy over raw TCP (net/http's server refuses
// the malformed Host header the stdio probe sends): sqli runs a key's
// pg_sleep, mcpOpen answers an MCP initialize for any key, and stdio runs
// the stdio test's command where the Host header's path is "/" (BadHost).
func liteLLMServer(t *testing.T, sqli, mcpOpen, stdio bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	answer := func(r *http.Request, body string) (int, string) {
		switch r.URL.Path {
		case "/openapi.json":
			return http.StatusOK, `{"openapi":"3.1.0","info":{"title":"LiteLLM API"}}`
		case "/chat/completions":
			if m := liteLLMTestSleep.FindStringSubmatch(r.Header.Get("Authorization")); m != nil && sqli {
				secs, _ := strconv.Atoi(m[1])
				time.Sleep(time.Duration(secs) * time.Second)
			}
			return http.StatusUnauthorized, `{"error":{"message":"Authentication Error"}}`
		case "/mcp/":
			if mcpOpen && strings.Contains(body, `"method":"initialize"`) {
				return http.StatusOK, "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\"}}\r\n\r\n"
			}
			return http.StatusInternalServerError, `{"error":"MCP request failed"}`
		case "/mcp-rest/test/connection":
			if !strings.HasSuffix(strings.SplitN(r.Host, "?", 2)[0], "/") {
				return http.StatusUnauthorized, `{"error":{"message":"No api key passed in."}}`
			}
			if m := liteLLMTestStdio.FindStringSubmatch(body); m != nil && stdio {
				secs, _ := strconv.Atoi(m[1])
				time.Sleep(time.Duration(secs) * time.Second)
				return http.StatusOK, `{"status":"error","message":"Failed to connect to MCP server."}`
			}
			return http.StatusForbidden, `{"detail":{"error":"Only PROXY_ADMIN users can perform this action."}}`
		}
		return http.StatusOK, "<html>LiteLLM</html>"
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					r, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					b, _ := io.ReadAll(r.Body)
					status, body := answer(r, string(b))
					fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(body), body)
					if r.Close {
						return
					}
				}
			}(c)
		}
	}()
	return "http://" + ln.Addr().String() + "/"
}

// TestLiteLLM: 1.83.3 (key SQL injection, open MCP, stdio test past
// BadHost) reports all three; 1.83.7 the MCP endpoint only; 1.84.0
// nothing.
func TestLiteLLM(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name             string
		sqli, mcp, stdio bool
		want             []string
	}{
		{"1.83.3", true, true, true, []string{ruleLiteLLMKeySQLi, ruleLiteLLMMCPStdio, ruleLiteLLMMCPAuth}},
		{"1.83.7", false, true, false, []string{ruleLiteLLMMCPAuth}},
		{"1.84.0", false, false, false, nil},
	} {
		u := liteLLMServer(t, c.sqli, c.mcp, c.stdio)
		rep := enginetest.RunWith(t, u, engine.Safe, engine.Settings{TimeDelay: time.Second}, LiteLLM{})
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		slices.Sort(got)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", c.name, got, want)
		}
	}
}
