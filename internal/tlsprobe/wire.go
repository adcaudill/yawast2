package tlsprobe

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"
)

// TLS record and handshake types.
const (
	recordAlert     = 21
	recordHandshake = 22

	msgServerHello       = 2
	msgCertificate       = 11
	msgServerKeyExchange = 12
	msgServerHelloDone   = 14

	extServerName          = 0
	extSupportedGroups     = 10
	extECPointFormats      = 11
	extSignatureAlgorithms = 13
	extPadding             = 21
	extSupportedVersions   = 43
	extKeyShare            = 51
	extRenegotiationInfo   = 0xff01
)

// helloRetryRandom marks a TLS 1.3 HelloRetryRequest (RFC 8446 §4.1.3).
var helloRetryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// downgradeSentinel12 ends the ServerHello random of a TLS 1.3 server that
// negotiates TLS 1.2 (RFC 8446 §4.1.3).
var downgradeSentinel12 = []byte{0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01}

// Hello describes a ClientHello to send.
type Hello struct {
	Version    uint16 // legacy_version (the maximum for TLS 1.2 and earlier)
	Suites     []uint16
	Groups     []uint16
	SigAlgs    []uint16
	ServerName string
	// Versions, if set, is sent as supported_versions (TLS 1.3 probes),
	// with an empty key_share so the server answers with a
	// HelloRetryRequest instead of completing the handshake.
	Versions []uint16
	// NoExtensions sends a bare ClientHello (for SSL 3.0).
	NoExtensions bool
	// Grease adds GREASE values (RFC 8701) to suites, groups, versions, and
	// extensions.
	Grease bool
	// PadTo pads the ClientHello to at least this many bytes.
	PadTo int
}

func put16(b *bytes.Buffer, v uint16) { _ = binary.Write(b, binary.BigEndian, v) }

func withLen16(b *bytes.Buffer, f func(*bytes.Buffer)) {
	var inner bytes.Buffer
	f(&inner)
	put16(b, uint16(inner.Len())) //nolint:gosec // ClientHello parts are far below 64 KB
	b.Write(inner.Bytes())
}

func ext(b *bytes.Buffer, typ uint16, f func(*bytes.Buffer)) {
	put16(b, typ)
	withLen16(b, f)
}

const grease = 0x0A0A

// Marshal returns the ClientHello as a TLS record.
func (h Hello) Marshal() []byte {
	var body bytes.Buffer
	put16(&body, h.Version)
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body.Write(random)
	sessionID := make([]byte, 32)
	_, _ = rand.Read(sessionID)
	body.WriteByte(32)
	body.Write(sessionID)
	withLen16(&body, func(b *bytes.Buffer) {
		if h.Grease {
			put16(b, grease)
		}
		for _, s := range h.Suites {
			put16(b, s)
		}
	})
	body.Write([]byte{1, 0}) // compression: null
	if !h.NoExtensions {
		withLen16(&body, func(b *bytes.Buffer) { h.extensions(b, body.Len()) })
	}

	var hs bytes.Buffer
	hs.WriteByte(1) // client_hello
	n := body.Len()
	hs.Write(binary.BigEndian.AppendUint32(nil, uint32(n))[1:]) //nolint:gosec // a ClientHello is under 16 MB
	hs.Write(body.Bytes())

	recordVersion := TLS10
	if h.Version == SSL30 {
		recordVersion = SSL30
	}
	var rec bytes.Buffer
	rec.WriteByte(recordHandshake)
	put16(&rec, recordVersion)
	withLen16(&rec, func(b *bytes.Buffer) { b.Write(hs.Bytes()) })
	return rec.Bytes()
}

func (h Hello) extensions(b *bytes.Buffer, sizeSoFar int) {
	if h.Grease {
		ext(b, 0x1A1A, func(*bytes.Buffer) {})
	}
	if h.ServerName != "" {
		ext(b, extServerName, func(b *bytes.Buffer) {
			withLen16(b, func(b *bytes.Buffer) {
				b.WriteByte(0) // host_name
				withLen16(b, func(b *bytes.Buffer) { b.WriteString(h.ServerName) })
			})
		})
	}
	if len(h.Groups) > 0 {
		ext(b, extSupportedGroups, func(b *bytes.Buffer) {
			withLen16(b, func(b *bytes.Buffer) {
				if h.Grease {
					put16(b, 0x2A2A)
				}
				for _, g := range h.Groups {
					put16(b, g)
				}
			})
		})
		ext(b, extECPointFormats, func(b *bytes.Buffer) { b.Write([]byte{1, 0}) })
	}
	if len(h.SigAlgs) > 0 && h.Version >= TLS12 {
		ext(b, extSignatureAlgorithms, func(b *bytes.Buffer) {
			withLen16(b, func(b *bytes.Buffer) {
				for _, s := range h.SigAlgs {
					put16(b, s)
				}
			})
		})
	}
	if len(h.Versions) > 0 {
		ext(b, extSupportedVersions, func(b *bytes.Buffer) {
			var vs bytes.Buffer
			if h.Grease {
				put16(&vs, 0x3A3A)
			}
			for _, v := range h.Versions {
				put16(&vs, v)
			}
			b.WriteByte(byte(vs.Len())) //nolint:gosec // at most a few versions
			b.Write(vs.Bytes())
		})
		ext(b, extKeyShare, func(b *bytes.Buffer) { put16(b, 0) }) // no shares: ask for a HelloRetryRequest
	}
	ext(b, extRenegotiationInfo, func(b *bytes.Buffer) { b.WriteByte(0) })
	if h.PadTo > 0 {
		// Record and handshake headers (9 bytes), what is written so far,
		// and this extension's 4-byte header.
		if pad := h.PadTo - (9 + sizeSoFar + 2 + b.Len() + 4); pad > 0 {
			ext(b, extPadding, func(b *bytes.Buffer) { b.Write(make([]byte, pad)) })
		}
	}
}

// KeyExchange is the server's ephemeral key exchange (ServerKeyExchange).
type KeyExchange struct {
	DH       bool     // finite-field DHE (otherwise ECDHE)
	P, G, Y  *big.Int // DHE parameters and public value
	Group    uint16   // ECDHE named curve
	Explicit bool     // ECDHE with explicit curve parameters
	Point    []byte   // ECDHE public point
	SigAlg   uint16   // signature scheme (TLS 1.2), 0 if not sent
}

// Response is what the server sent in reply to a ClientHello.
type Response struct {
	Version      uint16 // negotiated (from supported_versions for TLS 1.3)
	Random       []byte
	Suite        uint16
	Compression  byte
	Retry        bool   // a TLS 1.3 HelloRetryRequest
	Group        uint16 // TLS 1.3: the group selected in the HelloRetryRequest or key_share
	Extensions   map[uint16][]byte
	Certificates [][]byte
	KeyExchange  *KeyExchange
}

// Alert is a TLS alert the server sent instead of a ServerHello.
type Alert struct{ Level, Description byte }

func (a *Alert) Error() string { return fmt.Sprintf("TLS alert %d", a.Description) }

// ErrNoHandshake reports that the server closed the connection or sent
// something that is not a TLS handshake.
var ErrNoHandshake = errors.New("no TLS handshake")

// readResponse reads the server's first flight: until ServerHelloDone (TLS
// 1.2 and earlier) or the ServerHello (TLS 1.3, whose rest is encrypted).
func readResponse(r io.Reader, deadline time.Time) (*Response, error) {
	var hs []byte // handshake messages, reassembled across records
	var resp *Response
	header := make([]byte, 5)
	for {
		if time.Now().After(deadline) {
			return resp, ErrNoHandshake
		}
		if _, err := io.ReadFull(r, header); err != nil {
			if resp != nil && resp.Version == TLS13 {
				return resp, nil
			}
			return resp, ErrNoHandshake
		}
		n := int(binary.BigEndian.Uint16(header[3:]))
		if n > 1<<14+2048 {
			return resp, ErrNoHandshake
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return resp, ErrNoHandshake
		}
		switch header[0] {
		case recordAlert:
			if resp != nil {
				return resp, nil
			}
			if len(payload) >= 2 {
				return nil, &Alert{payload[0], payload[1]}
			}
			return nil, ErrNoHandshake
		case recordHandshake:
			hs = append(hs, payload...)
		default:
			if resp != nil {
				return resp, nil // e.g. TLS 1.3 ChangeCipherSpec or encrypted records
			}
			return nil, ErrNoHandshake
		}
		for len(hs) >= 4 {
			typ := hs[0]
			l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+l {
				break
			}
			msg := hs[4 : 4+l]
			hs = hs[4+l:]
			switch typ {
			case msgServerHello:
				var err error
				if resp, err = parseServerHello(msg); err != nil {
					return nil, err
				}
				if resp.Version == TLS13 {
					return resp, nil
				}
			case msgCertificate:
				if resp != nil {
					resp.Certificates = parseCertificates(msg)
				}
			case msgServerKeyExchange:
				if resp != nil {
					resp.KeyExchange = parseKeyExchange(msg, resp)
				}
			case msgServerHelloDone:
				if resp != nil {
					return resp, nil
				}
			}
		}
	}
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s
}

func (r *reader) u8() int {
	if s := r.take(1); s != nil {
		return int(s[0])
	}
	return 0
}

func (r *reader) u16() int {
	if s := r.take(2); s != nil {
		return int(binary.BigEndian.Uint16(s))
	}
	return 0
}

func (r *reader) vec8() []byte  { return r.take(r.u8()) }
func (r *reader) vec16() []byte { return r.take(r.u16()) }

func parseServerHello(msg []byte) (*Response, error) {
	r := &reader{b: msg}
	resp := &Response{Version: uint16(r.u16()), Random: r.take(32), Extensions: map[uint16][]byte{}} //nolint:gosec // 16-bit field
	r.vec8()                                                                                         // session id
	resp.Suite = uint16(r.u16())                                                                     //nolint:gosec // 16-bit field
	resp.Compression = byte(r.u8())                                                                  //nolint:gosec // 8-bit field
	if r.bad {
		return nil, ErrNoHandshake
	}
	if len(r.b) >= 2 {
		exts := &reader{b: r.vec16()}
		for len(exts.b) >= 4 && !exts.bad {
			typ := uint16(exts.u16()) //nolint:gosec // 16-bit field
			resp.Extensions[typ] = exts.vec16()
		}
	}
	if v, ok := resp.Extensions[extSupportedVersions]; ok && len(v) == 2 {
		resp.Version = binary.BigEndian.Uint16(v)
	}
	resp.Retry = bytes.Equal(resp.Random, helloRetryRandom)
	if ks, ok := resp.Extensions[extKeyShare]; ok && len(ks) >= 2 {
		resp.Group = binary.BigEndian.Uint16(ks)
	}
	return resp, nil
}

func parseCertificates(msg []byte) [][]byte {
	r := &reader{b: msg}
	list := &reader{b: r.take(r.u8()<<16 | r.u16())}
	var out [][]byte
	for len(list.b) >= 3 && !list.bad {
		out = append(out, list.take(list.u8()<<16|list.u16()))
	}
	return out
}

func parseKeyExchange(msg []byte, resp *Response) *KeyExchange {
	reg, _ := Default()
	suite, _ := reg.Suite(resp.Suite)
	r := &reader{b: msg}
	kx := &KeyExchange{}
	switch {
	case suite.DHE() || suite.KeyExchange == "DH_anon":
		kx.DH = true
		kx.P = new(big.Int).SetBytes(r.vec16())
		kx.G = new(big.Int).SetBytes(r.vec16())
		kx.Y = new(big.Int).SetBytes(r.vec16())
	case suite.ECDHE() || suite.KeyExchange == "ECDH_anon":
		switch r.u8() {
		case 3: // named_curve
			kx.Group = uint16(r.u16()) //nolint:gosec // 16-bit field
			kx.Point = r.vec8()
		default: // explicit_prime (1) or explicit_char2 (2)
			kx.Explicit = true
			return kx
		}
	default:
		return nil
	}
	if r.bad {
		return nil
	}
	if resp.Version >= TLS12 && len(r.b) >= 4 {
		kx.SigAlg = uint16(r.u16()) //nolint:gosec // 16-bit field
	}
	return kx
}
