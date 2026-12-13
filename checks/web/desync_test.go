package web

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// fakeDesyncServer is an HTTP/1.1 server over raw TCP whose POSTs mode
// decides: "pause-open" waits for the body until pause, then answers and
// reads on (what follows is a new request), "pause-close" answers after
// pause and closes, "early-discard" answers at once and discards the body
// (nginx), "early-keep" answers at once and reads the body as the next
// request (client-side desync), and "read" reads the body first.
type fakeDesyncServer struct {
	mode  string
	pause time.Duration
}

func (f fakeDesyncServer) serve(t *testing.T) string {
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
			go f.conn(c)
		}
	}()
	return "http://" + l.Addr().String() + "/"
}

func (f fakeDesyncServer) conn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return
		}
		method, path := fields[0], fields[1]
		cl := 0
		for {
			h, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if h == "\r\n" {
				break
			}
			if k, v, ok := strings.Cut(h, ":"); ok && strings.EqualFold(k, "Content-Length") {
				cl, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
		answer := func(status int, body string, closing bool) {
			conn := "keep-alive"
			if closing {
				conn = "close"
			}
			fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n%s", status, http.StatusText(status), len(body), conn, body)
		}
		if method == http.MethodGet {
			switch path {
			case "/":
				answer(200, "<html><body>home <a href=\"/docs/\">docs</a></body></html>", false)
			case "/docs/":
				answer(200, "<html><body>docs</body></html>", false)
			default:
				answer(404, "not found", false)
			}
			continue
		}
		switch f.mode {
		case "read":
			_, _ = io.CopyN(io.Discard, br, int64(cl))
			answer(200, "posted", false)
		case "early-discard":
			answer(301, "moved", false)
			_, _ = io.CopyN(io.Discard, br, int64(cl))
		case "early-keep":
			answer(301, "moved", false)
		case "pause-open", "pause-close":
			_ = c.SetReadDeadline(time.Now().Add(f.pause))
			n, _ := io.CopyN(io.Discard, br, int64(cl))
			if n == int64(cl) {
				answer(200, "posted", false)
				continue
			}
			answer(301, "moved", f.mode == "pause-close")
			if f.mode == "pause-close" {
				return
			}
		}
	}
}

func TestDesync(t *testing.T) {
	old := [3]time.Duration{desyncPauseWait, desyncImmediate, desyncOpenWait}
	desyncPauseWait, desyncImmediate, desyncOpenWait = 3*time.Second, 200*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { desyncPauseWait, desyncImmediate, desyncOpenWait = old[0], old[1], old[2] })
	pause := 500 * time.Millisecond
	tests := []struct {
		name      string
		srv       fakeDesyncServer
		intrusive string
		dangerous string
	}{
		{"pause, kept open (CVE-2022-22720)", fakeDesyncServer{mode: "pause-open", pause: pause}, "[http.desync.pause firm]", "[http.desync.pause certain]"},
		{"pause, closed", fakeDesyncServer{mode: "pause-close", pause: pause}, "[]", "[]"},
		{"early answer, body discarded (nginx)", fakeDesyncServer{mode: "early-discard"}, "[]", "[]"},
		{"early answer, body read as a request", fakeDesyncServer{mode: "early-keep"}, "[]", "[http.desync.client certain]"},
		{"body read first", fakeDesyncServer{mode: "read"}, "[]", "[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := tt.srv.serve(t)
			for _, lv := range []engine.Intrusiveness{engine.Intrusive, engine.Dangerous} {
				rep := enginetest.Run(t, target, lv, Desync{}, DesyncConfirm{})
				var got []string
				for _, f := range rep.Findings {
					if strings.HasPrefix(f.RuleID, "http.desync.") {
						got = append(got, f.RuleID+" "+f.Confidence.String())
					}
				}
				want := tt.intrusive
				if lv == engine.Dangerous {
					want = tt.dangerous
				}
				if fmt.Sprint(got) != want {
					t.Errorf("%s: got %v, want %s", lv, got, want)
				}
			}
		})
	}
}

// fakeH2 answers HTTP/2's preface with SETTINGS, and anything else with
// HTTP/1.1, over l.
func fakeH2(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			buf := make([]byte, len(http2Preface))
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			if strings.HasPrefix(string(buf), "PRI * HTTP/2.0") {
				_, _ = c.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0})
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}()
	}
}

func TestHTTP2(t *testing.T) {
	t.Parallel()
	// Offered in ALPN.
	offered := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	offered.EnableHTTP2 = true
	offered.StartTLS()
	t.Cleanup(offered.Close)
	// Accepted over TLS, offered only http/1.1.
	cert := offered.TLS.Certificates
	hl, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hl.Close() })
	go fakeH2(hl)
	// h2c over plain TCP.
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pl.Close() })
	go fakeH2(pl)
	// HTTP/1.1 only.
	h1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	t.Cleanup(h1.Close)
	for _, tt := range []struct{ target, value, rule string }{
		{offered.URL + "/", "offered (ALPN)", ""},
		{"https://" + hl.Addr().String() + "/", "accepted, not offered", ruleHTTP2Hidden},
		{"http://" + pl.Addr().String() + "/", "h2c (prior knowledge)", ""},
		{h1.URL + "/", "not supported", ""},
	} {
		rep := enginetest.Run(t, tt.target, engine.Safe, HTTP2{})
		obs := enginetest.Observations(rep, "http2")
		if len(obs) != 1 || obs[0].Value != tt.value {
			t.Errorf("%s: %+v", tt.target, obs)
		}
		rules := enginetest.RuleIDs(rep)
		if (tt.rule != "") != (len(rules) == 1 && rules[0] == tt.rule) || (tt.rule == "" && len(rules) > 0) {
			t.Errorf("%s: rules %v", tt.target, rules)
		}
	}
}
