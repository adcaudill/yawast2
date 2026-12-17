// Package grpcx is a client for gRPC services, for testing them: native
// gRPC over HTTP/2 (TLS, or cleartext with prior knowledge), gRPC-Web over
// HTTP/1.1, server reflection (v1 and v1alpha), schemas from reflection,
// descriptor sets, or .proto files, and method fields made injection points.
// It speaks the wire protocol itself (framing, trailers, status), with the
// protobuf library for messages, so requests go through yawast's HTTP client
// like any other.
package grpcx

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
)

// Status codes (google.rpc.Code).
const (
	OK              = 0
	Unknown         = 2
	InvalidArgument = 3
	NotFound        = 5
	PermissionDeny  = 7
	Unimplemented   = 12
	Internal        = 13
	Unavailable     = 14
	Unauthenticated = 16
)

var codeNames = []string{"OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS",
	"PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL",
	"UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"}

// CodeName is a status code's name.
func CodeName(code int) string {
	if code >= 0 && code < len(codeNames) {
		return codeNames[code]
	}
	return strconv.Itoa(code)
}

// Frame wraps a message in gRPC's length-prefixed framing (uncompressed).
func Frame(msg []byte) []byte {
	out := make([]byte, 5+len(msg))
	binary.BigEndian.PutUint32(out[1:5], uint32(len(msg))) //nolint:gosec // messages yawast builds are small
	copy(out[5:], msg)
	return out
}

// FrameGzip wraps a message gzip-compressed, flagged as compressed (sent
// with grpc-encoding: gzip).
func FrameGzip(msg []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write(msg)
	_ = w.Close()
	out := Frame(b.Bytes())
	out[0] = 1
	return out
}

// Padded is msg with an unknown field (number 15999) of n zero bytes
// appended: servers skip fields they don't know, so the message still
// means what it did, n bytes larger.
func Padded(msg []byte, n int) []byte {
	out := protowire.AppendTag(append([]byte(nil), msg...), 15999, protowire.BytesType)
	out = protowire.AppendVarint(out, uint64(n)) //nolint:gosec // n is small and positive
	return append(out, make([]byte, n)...)
}

// errFraming says a body isn't gRPC framing.
var errFraming = errors.New("grpcx: not gRPC framing")

// Unframe splits a body into its messages; a gRPC-Web body's trailer frame
// (flag 0x80) is returned apart. Compressed messages are skipped.
func Unframe(body []byte) (msgs [][]byte, trailer []byte, err error) {
	for len(body) > 0 {
		if len(body) < 5 {
			return msgs, trailer, errFraming
		}
		flag, n := body[0], binary.BigEndian.Uint32(body[1:5])
		if uint64(n) > uint64(len(body)-5) { //nolint:gosec // len(body) >= 5 here
			return msgs, trailer, errFraming
		}
		data := body[5 : 5+n]
		switch {
		case flag&0x80 != 0:
			trailer = data
		case flag&0x01 != 0:
			// compressed: we never ask for it, and don't read it
		default:
			msgs = append(msgs, data)
		}
		body = body[5+n:]
	}
	return msgs, trailer, nil
}

// Status is a reply's gRPC status.
type Status struct {
	Code    int
	Message string
	Known   bool // a grpc-status was sent
	// Details is grpc-status-details-bin (a google.rpc.Status), decoded.
	Details []byte
}

// statusOf reads a reply's status: from the trailers, or the headers of a
// trailers-only reply, or a gRPC-Web trailer frame.
func statusOf(resp *http.Response, webTrailer []byte) Status {
	h := http.Header{}
	for k, vs := range resp.Header {
		h[k] = vs
	}
	for k, vs := range resp.Trailer {
		h[k] = vs
	}
	if len(webTrailer) > 0 {
		r := textproto.NewReader(bufioReader(append(bytes.TrimRight(webTrailer, "\r\n"), "\r\n\r\n"...)))
		if mh, err := r.ReadMIMEHeader(); err == nil || len(mh) > 0 {
			for k, vs := range mh {
				h[k] = vs
			}
		}
	}
	var st Status
	if v := h.Get("Grpc-Status"); v != "" {
		st.Known = true
		st.Code, _ = strconv.Atoi(strings.TrimSpace(v))
	}
	st.Message = percentDecode(h.Get("Grpc-Message"))
	if v := h.Get("Grpc-Status-Details-Bin"); v != "" {
		st.Details, _ = base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
	}
	return st
}

// percentDecode undoes grpc-message's percent-encoding.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// webText decodes a grpc-web-text body (base64, possibly in chunks).
func webText(body []byte) []byte {
	var out []byte
	for _, part := range bytes.Split(bytes.TrimSpace(body), []byte("=")) {
		if len(part) == 0 {
			continue
		}
		if d, err := base64.RawStdEncoding.DecodeString(string(part)); err == nil {
			out = append(out, d...)
		}
	}
	return out
}

func bufioReader(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }
