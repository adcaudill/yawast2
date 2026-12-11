package httpx

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6455's handshake uses SHA-1
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// WSOptions describe a WebSocket handshake as a browser would send it: a
// page's script can't set headers on a WebSocket, so only the Origin, the
// subprotocols, and the browser's cookies are sent (with the User-Agent).
type WSOptions struct {
	// Origin is the page's origin ("" sends none; "null" a sandboxed
	// frame's).
	Origin string
	// Protocols are offered in Sec-WebSocket-Protocol.
	Protocols []string
	// Cookie is sent as the Cookie header, as the browser has it. The
	// client's own --cookie and session are not added: the caller says
	// which cookies the browser would send.
	Cookie string
}

// WSMessage is a message received, or sent, on a WebSocket.
type WSMessage struct {
	Sent   bool // sent by yawast
	Binary bool
	Data   []byte
	// Close is a close frame: Code is its status code (0 without one).
	Close bool
	Code  int
}

// String renders the message for evidence.
func (m WSMessage) String() string {
	dir := "← "
	if m.Sent {
		dir = "→ "
	}
	switch {
	case m.Close && m.Code != 0:
		return fmt.Sprintf("%sclose %d %s", dir, m.Code, strings.ToValidUTF8(string(m.Data), "�"))
	case m.Close:
		return dir + "close"
	case m.Binary:
		return fmt.Sprintf("%s[binary, %d bytes] %q", dir, len(m.Data), m.Data[:min(len(m.Data), 64)])
	}
	return dir + strings.ToValidUTF8(string(m.Data), "�")
}

// WebSocket is an open WebSocket connection (client side, RFC 6455).
type WebSocket struct {
	// Exchange is the handshake, with the messages so far as its body.
	Exchange *Exchange
	// Protocol is the subprotocol the server chose.
	Protocol string

	conn   io.ReadWriteCloser
	wmu    sync.Mutex
	in     chan WSMessage
	mu     sync.Mutex
	log    []WSMessage
	closed bool // the server closed it, or the connection ended
	done   chan struct{}
	once   sync.Once
}

// Limits for a WebSocket's messages: each is cut to wsMaxMessage bytes,
// and a connection keeps at most wsMaxLog of them.
const (
	wsMaxMessage = 64 << 10
	wsMaxLog     = 50
)

// ErrNotUpgraded is returned by WebSocket when the server answered the
// handshake without switching protocols: the Exchange holds its answer.
var ErrNotUpgraded = errors.New("websocket: the server did not switch protocols")

// WebSocket opens a WebSocket to u (ws, wss, http, or https), sending the
// handshake through the scan's client: its proxy, TLS settings, scope, rate
// limit, and request count apply. When the server doesn't switch protocols
// the error is ErrNotUpgraded and the Exchange holds the response. The
// connection must be closed with Close.
func (c *Client) WebSocket(ctx context.Context, u *url.URL, o WSOptions) (*WebSocket, *Exchange, error) {
	hu := *u
	switch strings.ToLower(hu.Scheme) {
	case "ws":
		hu.Scheme = "http"
	case "wss":
		hu.Scheme = "https"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hu.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	k := base64.StdEncoding.EncodeToString(key)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", k)
	if c.opts.UserAgent != "" {
		req.Header.Set("User-Agent", c.opts.UserAgent)
	}
	if o.Origin != "" {
		req.Header.Set("Origin", o.Origin)
	}
	if len(o.Protocols) > 0 {
		req.Header.Set("Sec-WebSocket-Protocol", strings.Join(o.Protocols, ", "))
	}
	if o.Cookie != "" {
		req.Header.Set("Cookie", o.Cookie)
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")

	if !c.opts.Scope.Allows(req.URL) {
		c.outOfScope.Add(1)
		return nil, nil, ErrOutOfScope
	}
	if err := c.throttle.wait(ctx); err != nil {
		return nil, nil, err
	}
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, nil, err
		}
	}
	secrets := slices.Clone(c.secrets)
	if s := c.session.Load(); s != nil {
		secrets = append(secrets, s.Secrets...)
	}
	// The connection outlives the request: its context is cancelled only
	// when the handshake's response takes too long, or ctx ends during it
	// (cancelling it later would close the switched connection).
	hctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	timer := time.AfterFunc(c.timeout(), cancel)
	stopCtx := context.AfterFunc(ctx, cancel)
	c.count.Add(1)
	start := time.Now()
	hc := *c.hc
	hc.Timeout = 0
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req.WithContext(hctx))
	timer.Stop()
	stopCtx()
	if err != nil {
		cancel()
		if ctx.Err() == nil {
			c.failed.Add(1)
		}
		return nil, nil, err
	}
	ex := &Exchange{secrets: secrets, Request: req, Response: resp, Duration: time.Since(start)}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, c.opts.MaxBodyBytes))
		_ = resp.Body.Close()
		ex.Body = body
		cancel()
		return nil, ex, ErrNotUpgraded
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	want := wsAccept(k)
	if !ok || resp.Header.Get("Sec-WebSocket-Accept") != want {
		_ = resp.Body.Close()
		cancel()
		return nil, ex, ErrNotUpgraded
	}
	ws := &WebSocket{Exchange: ex, Protocol: resp.Header.Get("Sec-WebSocket-Protocol"), conn: rwc,
		in: make(chan WSMessage, wsMaxLog), done: make(chan struct{})}
	go ws.read()
	// The connection ends with the scan.
	stop := context.AfterFunc(ctx, func() { _ = ws.Close() })
	go func() { <-ws.done; stop(); cancel() }()
	return ws, ex, nil
}

// wsAccept is the Sec-WebSocket-Accept value for key.
func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec // as RFC 6455 says
	return base64.StdEncoding.EncodeToString(h[:])
}

// Send sends a text message.
func (ws *WebSocket) Send(text string) error {
	ws.record(WSMessage{Sent: true, Data: []byte(text)})
	return ws.write(0x1, []byte(text))
}

// Receive returns the messages received within d (or until max of them
// came, or the connection closed), in order.
func (ws *WebSocket) Receive(ctx context.Context, d time.Duration, maxMessages int) []WSMessage {
	var out []WSMessage
	t := time.NewTimer(d)
	defer t.Stop()
	for len(out) < maxMessages {
		select {
		case m, ok := <-ws.in:
			if !ok {
				return out
			}
			out = append(out, m)
			if m.Close {
				return out
			}
		case <-t.C:
			return out
		case <-ctx.Done():
			return out
		}
	}
	return out
}

// Closed reports whether the server closed the connection (or it ended).
func (ws *WebSocket) Closed() bool {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	return ws.closed
}

// Messages returns every message sent and received so far.
func (ws *WebSocket) Messages() []WSMessage {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	return slices.Clone(ws.log)
}

// Transcript renders the messages, one a line, for evidence.
func (ws *WebSocket) Transcript() string {
	var b strings.Builder
	for _, m := range ws.Messages() {
		b.WriteString(m.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// Evidence is the handshake as evidence, with the messages sent and
// received as the response's body.
func (ws *WebSocket) Evidence() Exchange {
	ex := *ws.Exchange
	ex.Body = []byte(ws.Transcript())
	return ex
}

// Close sends a close frame and closes the connection.
func (ws *WebSocket) Close() error {
	var err error
	ws.once.Do(func() {
		_ = ws.write(0x8, []byte{0x03, 0xe8}) // 1000, normal closure
		err = ws.conn.Close()
	})
	return err
}

func (ws *WebSocket) record(m WSMessage) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if len(ws.log) < wsMaxLog {
		ws.log = append(ws.log, m)
	}
}

// write sends one frame, masked as a client must.
func (ws *WebSocket) write(opcode byte, payload []byte) error {
	ws.wmu.Lock()
	defer ws.wmu.Unlock()
	return writeFrame(ws.conn, opcode, payload)
}

func writeFrame(w io.Writer, opcode byte, payload []byte) error {
	hdr := []byte{0x80 | opcode}
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 0xffff:
		hdr = binary.BigEndian.AppendUint16(append(hdr, 0x80|126), uint16(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	mask := make([]byte, 4)
	_, _ = rand.Read(mask)
	hdr = append(hdr, mask...)
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ mask[i%4]
	}
	_, err := w.Write(append(hdr, masked...))
	return err
}

// read reads frames until the connection ends, answering pings and
// joining fragmented messages.
func (ws *WebSocket) read() {
	defer func() {
		ws.mu.Lock()
		ws.closed = true
		ws.mu.Unlock()
		close(ws.in)
		close(ws.done)
	}()
	br := bufio.NewReader(ws.conn)
	var msg []byte
	var msgOp byte
	for {
		fin, op, payload, err := readFrame(br)
		if err != nil {
			return
		}
		switch op {
		case 0x9: // ping
			_ = ws.write(0xA, payload)
			continue
		case 0xA: // pong
			continue
		case 0x8:
			m := WSMessage{Close: true}
			if len(payload) >= 2 {
				m.Code = int(binary.BigEndian.Uint16(payload))
				m.Data = payload[2:]
			}
			ws.deliver(m)
			_ = ws.Close()
			return
		case 0x0:
			msg = append(msg, payload...)
		default:
			msg, msgOp = payload, op
		}
		if len(msg) > wsMaxMessage {
			msg = msg[:wsMaxMessage]
		}
		if fin {
			ws.deliver(WSMessage{Binary: msgOp == 0x2, Data: msg})
			msg = nil
		}
	}
}

func (ws *WebSocket) deliver(m WSMessage) {
	ws.record(m)
	select {
	case ws.in <- m:
	default: // nobody is reading: the log keeps it
	}
}

// readFrame reads one frame. Payloads over wsMaxMessage are read and cut.
func readFrame(br *bufio.Reader) (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(br, h[:]); err != nil {
		return
	}
	fin, op = h[0]&0x80 != 0, h[0]&0x0f
	masked := h[1]&0x80 != 0
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(br, b[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(br, b[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(br, mask[:]); err != nil {
			return
		}
	}
	keep := min(n, wsMaxMessage)
	payload = make([]byte, keep)
	if _, err = io.ReadFull(br, payload); err != nil {
		return
	}
	if n > keep {
		if _, err = io.CopyN(io.Discard, br, int64(n-keep)); err != nil {
			return
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return
}
