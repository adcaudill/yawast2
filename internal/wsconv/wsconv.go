// Package wsconv holds conversations with a WebSocket endpoint: opened as
// a page would open it (an origin, cookies, subprotocols), its client's
// first messages said, and what the server answers listened to, with ways
// to tell two conversations apart without what changes from one connection
// to the next.
package wsconv

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// Options say how to open and talk.
type Options struct {
	// Kind is the client (websocket, socket.io, graphql, stomp, signalr,
	// ...): its first message is said unless Frames are given.
	Kind      string
	Protocols []string
	Origin    string
	Cookie    string
	// Host is the site's host, for STOMP's CONNECT.
	Host string
	// Frames, if set, are said in place of the client's first message, in
	// order (a page's own opening, recorded in the browser). For
	// socket.io, the server's open packet is listened for first.
	Frames []string
	// Quiet is how long to wait for the next message; Listen the longest
	// to listen after each thing said.
	Quiet, Listen time.Duration
}

// Talk is one conversation.
type Talk struct {
	Origin, Cookie string
	// Status is the handshake's status (101 when opened; -1 when nothing
	// usable answered).
	Status   int
	Ex       *httpx.Exchange
	Received []httpx.WSMessage
}

// Open reports whether the server switched protocols.
func (t *Talk) Open() bool { return t.Status == http.StatusSwitchingProtocols }

// Signature is what the conversation showed, without what changes from one
// connection to the next (IDs, times, tokens).
func (t *Talk) Signature() string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(t.Status))
	for _, m := range t.Received {
		b.WriteString("|")
		if m.Close {
			b.WriteString("close " + strconv.Itoa(m.Code))
			continue
		}
		b.WriteString(Normalize(string(m.Data)))
	}
	return b.String()
}

var (
	uuidRe   = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	tokenRe  = regexp.MustCompile(`[A-Za-z0-9_\-+/=]{16,}`)
	hexRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{8,}\b`)
	numberRe = regexp.MustCompile(`\d+`)
)

// Normalize takes out of a message what changes from one connection to the
// next: UUIDs, tokens, hex, numbers.
func Normalize(s string) string {
	s = uuidRe.ReplaceAllString(s, "U")
	s = tokenRe.ReplaceAllString(s, "T")
	s = hexRe.ReplaceAllString(s, "H")
	return numberRe.ReplaceAllString(s, "N")
}

// Coarse is the signature without the messages' content: whether the
// server switched protocols, whether it sent anything, and how it closed.
func (t *Talk) Coarse() string {
	s := strconv.Itoa(t.Status)
	n := 0
	for _, m := range t.Received {
		if m.Close {
			s += "|close " + strconv.Itoa(m.Code)
			continue
		}
		n++
	}
	return s + "|" + strconv.Itoa(min(n, 1))
}

// Refused reports whether the server closed the connection with an error
// (a policy violation, an application's 4xxx code) rather than normally.
func (t *Talk) Refused() bool {
	for _, m := range t.Received {
		if m.Close && m.Code != 1000 && m.Code != 1001 && m.Code != 0 {
			return true
		}
	}
	return false
}

// Text is what the server sent, joined (close frames left out).
func (t *Talk) Text() string {
	var parts []string
	for _, m := range t.Received {
		if !m.Close {
			parts = append(parts, string(m.Data))
		}
	}
	return strings.Join(parts, "\n")
}

// Hello is a client's first message, which every client of its kind sends
// and which changes nothing: socket.io's namespace connect, GraphQL's
// connection_init, STOMP's CONNECT, SignalR's protocol handshake.
func Hello(kind, protocol, host string) string {
	switch kind {
	case "socket.io":
		return "40"
	case "graphql":
		return `{"type":"connection_init","payload":{}}`
	case "stomp":
		return "CONNECT\naccept-version:1.2,1.1,1.0\nheart-beat:0,0\nhost:" + host + "\n\n\x00"
	case "signalr":
		return `{"protocol":"json","version":1}` + "\x1e"
	}
	if strings.Contains(protocol, "stomp") {
		return Hello("stomp", "", host)
	}
	return ""
}

// Converse opens u as o says, says the client's first message (or o's
// frames), and listens.
func Converse(ctx context.Context, c *httpx.Client, u *url.URL, o Options) *Talk {
	t := &Talk{Origin: o.Origin, Cookie: o.Cookie}
	ws, ex, err := c.WebSocket(httpx.Unwatched(ctx), u, httpx.WSOptions{Origin: o.Origin, Protocols: o.Protocols, Cookie: o.Cookie})
	t.Ex = ex
	if ex != nil {
		t.Status = ex.Response.StatusCode
	}
	if err != nil {
		// No answer, or a 101 that isn't a WebSocket (a wrong
		// Sec-WebSocket-Accept): not opened.
		if !errors.Is(err, httpx.ErrNotUpgraded) || t.Open() {
			t.Status = -1
		}
		return t
	}
	defer func() { _ = ws.Close() }()
	listen := func() {
		deadline := time.Now().Add(o.Listen)
		for time.Now().Before(deadline) {
			got := ws.Receive(ctx, o.Quiet, 10)
			t.Received = append(t.Received, got...)
			if len(got) == 0 || ws.Closed() || len(t.Received) >= 10 {
				return
			}
		}
	}
	frames := o.Frames
	if frames == nil {
		if h := Hello(o.Kind, ws.Protocol, o.Host); h != "" {
			frames = []string{h}
		}
	}
	if o.Kind == "socket.io" {
		listen() // the open packet first
	}
	for _, f := range frames {
		if ws.Closed() {
			break
		}
		_ = ws.Send(f)
		listen()
	}
	if len(frames) == 0 && o.Kind != "socket.io" {
		listen()
	}
	ev := ws.Evidence()
	t.Ex = &ev
	return t
}
