package httpxtest

import (
	"bufio"
	"crypto/sha1" //nolint:gosec // RFC 6455's handshake uses SHA-1
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
)

// WSConn is the server side of a WebSocket, for test servers.
type WSConn struct {
	conn net.Conn
	br   *bufio.Reader
}

// WSUpgrade completes a WebSocket handshake on w (status 101), choosing
// protocol when it isn't "". It returns nil when r isn't a handshake.
func WSUpgrade(w http.ResponseWriter, r *http.Request, protocol string) *WSConn {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		http.Error(w, "not a WebSocket handshake", http.StatusBadRequest)
		return nil
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil
	}
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec // as RFC 6455 says
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(h[:]) + "\r\n"
	if protocol != "" {
		resp += "Sec-WebSocket-Protocol: " + protocol + "\r\n"
	}
	if _, err := conn.Write([]byte(resp + "\r\n")); err != nil {
		_ = conn.Close()
		return nil
	}
	return &WSConn{conn: conn, br: brw.Reader}
}

// Send sends a text message.
func (c *WSConn) Send(text string) error { return c.frame(0x1, []byte(text)) }

// CloseWith sends a close frame with code and closes the connection.
func (c *WSConn) CloseWith(code int, reason string) {
	_ = c.frame(0x8, append(binary.BigEndian.AppendUint16(nil, uint16(code)), reason...)) //nolint:gosec // close codes fit
	_ = c.conn.Close()
}

// Close closes the connection.
func (c *WSConn) Close() { _ = c.conn.Close() }

// Read returns the next text or binary message (unmasked), answering pings;
// it returns an error when the client closes the connection.
func (c *WSConn) Read() (string, error) {
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return "", err
		}
		op, n := h[0]&0x0f, uint64(h[1]&0x7f)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return "", err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return "", err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		var mask [4]byte
		if h[1]&0x80 != 0 {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return "", err
			}
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(c.br, p); err != nil {
			return "", err
		}
		for i := range p {
			p[i] ^= mask[i%4]
		}
		switch op {
		case 0x8:
			return "", io.EOF
		case 0x9:
			_ = c.frame(0xA, p)
		case 0x1, 0x2:
			return string(p), nil
		}
	}
}

// frame writes an unmasked frame, as a server does.
func (c *WSConn) frame(op byte, p []byte) error {
	hdr := []byte{0x80 | op}
	switch n := len(p); {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 0xffff:
		hdr = binary.BigEndian.AppendUint16(append(hdr, 126), uint16(n))
	default:
		hdr = append(hdr, 127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	_, err := c.conn.Write(append(hdr, p...))
	return err
}
