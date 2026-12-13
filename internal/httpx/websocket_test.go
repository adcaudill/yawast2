package httpx

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/httpx/httpxtest"
)

func TestWebSocket(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/no" {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		if r.Header.Get("Origin") != "https://a.example" || r.Header.Get("Cookie") != "sid=1" ||
			r.Header.Get("Sec-WebSocket-Protocol") != "p1, p2" || r.Header.Get("Authorization") != "" {
			http.Error(w, "unexpected handshake", http.StatusBadRequest)
			return
		}
		c := httpxtest.WSUpgrade(w, r, "p2")
		if c == nil {
			return
		}
		msg, err := c.Read()
		if err != nil {
			return
		}
		_ = c.Send("echo " + msg)
		_ = c.Send(strings.Repeat("x", 70000)) // a 64-bit length, cut to wsMaxMessage
		c.CloseWith(4401, "bye")
	}))
	defer srv.Close()
	opts := DefaultOptions()
	opts.Headers = http.Header{"Authorization": {"Bearer not-sent"}}
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("ws" + strings.TrimPrefix(srv.URL, "http") + "/live")
	ctx := context.Background()
	ws, ex, err := c.WebSocket(ctx, u, WSOptions{Origin: "https://a.example", Protocols: []string{"p1", "p2"}, Cookie: "sid=1"})
	if err != nil {
		t.Fatalf("%v (%+v)", err, ex)
	}
	defer ws.Close()
	if ws.Protocol != "p2" || ex.Response.StatusCode != 101 {
		t.Errorf("protocol %q, status %d", ws.Protocol, ex.Response.StatusCode)
	}
	if err := ws.Send("hi"); err != nil {
		t.Fatal(err)
	}
	got := ws.Receive(ctx, 2*time.Second, 10)
	if len(got) != 3 || string(got[0].Data) != "echo hi" || len(got[1].Data) != wsMaxMessage || !got[2].Close || got[2].Code != 4401 {
		t.Fatalf("received %d: %v", len(got), got)
	}
	if !ws.Closed() {
		time.Sleep(100 * time.Millisecond)
	}
	if !ws.Closed() {
		t.Error("not closed")
	}
	tr := ws.Evidence()
	if !strings.Contains(string(tr.Body), "→ hi\n← echo hi\n") || !strings.Contains(string(tr.Body), "← close 4401 bye") {
		t.Errorf("transcript %s", tr.Body)
	}

	u.Path = "/no"
	_, ex, err = c.WebSocket(ctx, u, WSOptions{})
	if !errors.Is(err, ErrNotUpgraded) || ex == nil || ex.Response.StatusCode != 403 || !strings.Contains(string(ex.Body), "origin") {
		t.Errorf("refused: %v %+v", err, ex)
	}
	if c.RequestCount() != 2 {
		t.Errorf("counted %d", c.RequestCount())
	}
}

func TestReadFrameFragments(t *testing.T) {
	t.Parallel()
	// A text message in two fragments, with a ping between them, as
	// servers may send.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
			wsAccept(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n")
		_ = brw.Flush()
		frame := func(b0 byte, p string) { _, _ = conn.Write(append([]byte{b0, uint8(len(p) & 0x7f)}, p...)) }
		frame(0x01, "hel") // text, not final
		frame(0x89, "")    // ping
		frame(0x80, "lo")  // continuation, final
		var h [2]byte
		_, _ = brw.Read(h[:]) // the pong
		frame(0x88, string(binary.BigEndian.AppendUint16(nil, 1000)))
	}))
	defer srv.Close()
	c, _ := New(DefaultOptions())
	u, _ := url.Parse(srv.URL)
	ws, _, err := c.WebSocket(context.Background(), u, WSOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	got := ws.Receive(context.Background(), 2*time.Second, 5)
	if len(got) != 2 || string(got[0].Data) != "hello" || got[1].Code != 1000 {
		t.Errorf("got %v", got)
	}
}

func TestWSAccept(t *testing.T) {
	t.Parallel()
	// RFC 6455, section 1.3.
	if got := wsAccept("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Errorf("got %s", got)
	}
}
