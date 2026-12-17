package apps

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// fakeAJP answers one AJP request: with web.xml (vulnerable) when the
// include attributes ask for it, or 403.
func fakeAJP(t *testing.T, vulnerable bool) int {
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
			var hdr [4]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				_ = c.Close()
				continue
			}
			req := make([]byte, binary.BigEndian.Uint16(hdr[2:]))
			_, _ = io.ReadFull(c, req)
			status, body := 403, []byte("Forbidden")
			if vulnerable && bytes.Contains(req, []byte("/WEB-INF/web.xml")) {
				status, body = 200, []byte(`<?xml version="1.0"?><web-app version="4.0"><display-name>app</display-name></web-app>`)
			}
			send := func(p []byte) {
				out := []byte{'A', 'B'}
				out = binary.BigEndian.AppendUint16(out, uint16(len(p))) //nolint:gosec // short test packets
				_, _ = c.Write(append(out, p...))
			}
			h := []byte{0x04}
			h = binary.BigEndian.AppendUint16(h, uint16(status))
			h = append(h, 0, 2, 'O', 'K', 0, 0, 0)
			send(h)
			chunk := []byte{0x03}
			chunk = binary.BigEndian.AppendUint16(chunk, uint16(len(body))) //nolint:gosec // a short test body
			send(append(append(chunk, body...), 0))
			send([]byte{0x05, 1})
			_ = c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestGhostcat(t *testing.T) {
	old := ajpPort
	t.Cleanup(func() { ajpPort = old })
	for _, vulnerable := range []bool{true, false} {
		ajpPort = fakeAJP(t, vulnerable)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Set-Cookie", "JSESSIONID=1; Path=/; HttpOnly")
			fmt.Fprint(w, `<html><a href="/index.jsp">home</a></html>`)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Ghostcat{})
		srv.Close()
		got := false
		for _, f := range rep.Findings {
			got = got || f.RuleID == ruleGhostcat
		}
		if got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
