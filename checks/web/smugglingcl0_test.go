package web

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// overflowServer stands in for HAProxy in front of a keep-alive back end:
// "vulnerable" treats a request with a header name over 255 characters as
// having no body, so the body is read as the next request (2.0.24);
// "fixed" refuses such a request (400) and closes; "plain" frames it by its
// Content-Length. "/" is a page; any other path is 404, naming the path.
func overflowServer(t *testing.T, mode string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					long := false
					for k := range req.Header {
						long = long || len(k) > 255
					}
					switch {
					case len(req.TransferEncoding) > 0 || req.Header.Get("Transfer-Encoding") != "":
						// refused, as many front ends do: the timing probes answered at once
						fmt.Fprint(c, "HTTP/1.1 400 Bad request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
						return
					case long && mode == "fixed":
						fmt.Fprint(c, "HTTP/1.1 400 Bad request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
						return
					case long && mode == "vulnerable":
						// the body stays in br: the next request
					default:
						_, _ = io.Copy(io.Discard, req.Body)
					}
					status, body := "200 OK", "the home page"
					if req.Method == http.MethodGet && req.URL.Path != "/" {
						status, body = "404 Not Found", "no page at "+req.URL.Path
					}
					fmt.Fprintf(c, "HTTP/1.1 %s\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
					if strings.EqualFold(req.Header.Get("Connection"), "close") {
						return
					}
				}
			}(c)
		}
	}()
	return "http://" + ln.Addr().String() + "/"
}

// TestSmuggleOverflow: at the dangerous level, a front end whose header
// name length overflows (CVE-2021-40346) is reported, through the next
// request answered as the smuggled one; a fixed one and one framing by
// Content-Length aren't, and nothing is tried below the dangerous level.
func TestSmuggleOverflow(t *testing.T) {
	for _, tt := range []struct {
		mode  string
		level engine.Intrusiveness
		want  bool
	}{
		{"vulnerable", engine.Dangerous, true},
		{"vulnerable", engine.Intrusive, false},
		{"fixed", engine.Dangerous, false},
		{"plain", engine.Dangerous, false},
	} {
		rep := enginetest.Run(t, overflowServer(t, tt.mode), tt.level, Smuggling{})
		var got bool
		for _, f := range enginetest.Find(rep, ruleSmuggling) {
			got = got || strings.Contains(f.Evidence.Data["cve"], "CVE-2021-40346")
		}
		if got != tt.want {
			t.Errorf("%s at %v: found %v (%v)", tt.mode, tt.level, got, rep.Findings)
		}
	}
}
