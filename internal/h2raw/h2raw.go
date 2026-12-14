// Package h2raw sends one HTTP/2 request with header fields Go's client
// refuses to send (connection-specific fields, line breaks in values), to
// test how a server treats them, and reads the answer's status and header
// fields as sent, unvalidated.
package h2raw

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Field is a header field.
type Field = hpack.HeaderField

// Response is the server's answer to the request.
type Response struct {
	Status  int     // 0 when it answered with a reset or GOAWAY
	Headers []Field // as sent, pseudo-header fields included
	Reset   bool    // the stream was reset (RST_STREAM)
	Code    http2.ErrCode
	GoAway  bool          // the connection was closed (GOAWAY) instead
	Body    []byte        // the response's body (up to maxBody), when read
	Elapsed time.Duration // from the request's last frame to the response's headers
}

// Request is the request Do sends.
type Request struct {
	Method, Authority, Path string
	Headers                 []Field // after the pseudo-header fields
	Body                    []byte  // sent as one DATA frame, if any
	ReadBody                bool    // read the response's body too
}

// maxBody bounds the response body read.
const maxBody = 64 << 10

// Refused reports a request the server didn't answer: a reset stream, a
// closed connection, or a 400 (what RFC 9113 asks for a malformed request).
func (r *Response) Refused() bool {
	return r.Reset || r.GoAway || r.Status == 0 || r.Status == 400
}

const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// Get sends GET path to authority over conn, which has negotiated h2,
// with extra header fields after the pseudo-header fields, and reads the
// response's header block (not its body). conn is closed.
func Get(ctx context.Context, conn net.Conn, authority, path string, extra []Field, timeout time.Duration) (*Response, error) {
	return Do(ctx, conn, Request{Method: "GET", Authority: authority, Path: path, Headers: extra}, timeout)
}

// Do sends r over conn, which has negotiated h2, and reads the response's
// header block (and, with ReadBody, its body). conn is closed. A response
// that doesn't come within timeout is an error (os.ErrDeadlineExceeded).
func Do(ctx context.Context, conn net.Conn, r Request, timeout time.Duration) (*Response, error) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := conn.Write([]byte(preface)); err != nil {
		return nil, err
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		return nil, err
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	fields := []Field{{Name: ":method", Value: r.Method}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: r.Authority}, {Name: ":path", Value: r.Path}, {Name: "user-agent", Value: "yawast"}}
	for _, f := range append(fields, r.Headers...) {
		if err := enc.WriteField(f); err != nil {
			return nil, err
		}
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndStream: len(r.Body) == 0, EndHeaders: true}); err != nil {
		return nil, err
	}
	if len(r.Body) > 0 {
		if err := fr.WriteData(1, true, r.Body); err != nil {
			return nil, err
		}
	}
	sent := time.Now()
	dec := hpack.NewDecoder(4096, nil)
	var frag []byte
	var resp *Response
	finish := func() (*Response, error) {
		resp.Elapsed = time.Since(sent)
		if !r.ReadBody {
			return resp, nil
		}
		for len(resp.Body) < maxBody {
			f, err := fr.ReadFrame()
			if err != nil {
				return resp, nil // what came is enough
			}
			switch f := f.(type) {
			case *http2.DataFrame:
				if f.StreamID == 1 {
					resp.Body = append(resp.Body, f.Data()...)
					if f.StreamEnded() {
						return resp, nil
					}
				}
			case *http2.RSTStreamFrame, *http2.GoAwayFrame:
				return resp, nil
			}
		}
		return resp, nil
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return nil, err
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := fr.WriteSettingsAck(); err != nil {
					return nil, err
				}
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		case *http2.GoAwayFrame:
			return &Response{GoAway: true, Code: f.ErrCode, Elapsed: time.Since(sent)}, nil
		case *http2.RSTStreamFrame:
			if f.StreamID == 1 {
				return &Response{Reset: true, Code: f.ErrCode, Elapsed: time.Since(sent)}, nil
			}
		case *http2.HeadersFrame:
			if f.StreamID != 1 {
				continue
			}
			frag = append(frag, f.HeaderBlockFragment()...)
			if f.HeadersEnded() {
				if resp, err = decode(dec, frag); err != nil {
					return nil, err
				}
				if f.StreamEnded() {
					r.ReadBody = false
				}
				return finish()
			}
		case *http2.ContinuationFrame:
			if f.StreamID != 1 {
				continue
			}
			frag = append(frag, f.HeaderBlockFragment()...)
			if f.HeadersEnded() {
				if resp, err = decode(dec, frag); err != nil {
					return nil, err
				}
				return finish()
			}
		}
	}
}

func decode(dec *hpack.Decoder, block []byte) (*Response, error) {
	fields, err := dec.DecodeFull(block)
	if err != nil {
		return nil, err
	}
	r := &Response{Headers: fields}
	for _, f := range fields {
		if f.Name == ":status" {
			r.Status, _ = strconv.Atoi(f.Value)
		}
	}
	if r.Status == 0 {
		return nil, errors.New("h2raw: a response without :status")
	}
	return r, nil
}
