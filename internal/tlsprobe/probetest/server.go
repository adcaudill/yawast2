// Package probetest runs a scriptable TLS server for tests: it answers
// ClientHellos the way a server with a given configuration would, including
// configurations no real library will serve (SSL 2.0, export suites, tiny
// DH groups, binary curves), and sends only its first flight.
package probetest

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/tlsprobe"
)

// Config describes the simulated server.
type Config struct {
	// SSLv2 cipher specs; nil disables SSL 2.0.
	SSLv2 []uint32
	// Suites per version (SSL 3.0 to TLS 1.3), in the server's preference.
	Suites      map[uint16][]uint16
	ServerOrder bool
	Groups13    []uint16 // TLS 1.3 groups, in preference order
	Curves      []uint16 // ECDHE curves for TLS 1.2 and earlier
	Explicit    bool     // answer the explicit-curve markers with explicit parameters
	DHPrime     *big.Int // DHE prime (2048-bit if nil)
	ReuseDH     bool     // the same DHE public value every handshake
	ReuseECDH   bool     // the same ECDHE point every handshake
	SigAlgs     []uint16 // signature schemes the server can use (TLS 1.2)
	NoSentinel  bool     // a TLS 1.3 server omitting the downgrade sentinel
	// Intolerance: close the connection on GREASE values, ClientHellos over
	// 512 bytes, or a legacy_version above TLS 1.2; on a ClientHello of 256
	// to 511 bytes (F5's), more than 128 suites, or an empty last extension.
	GreaseIntolerant, SizeIntolerant, VersionIntolerant         bool
	MediumIntolerant, ManySuitesIntolerant, EmptyLastIntolerant bool
	// Protocol features (TLS 1.2 and earlier): accept DEFLATE compression,
	// return the heartbeat or extended master secret extensions, offer NPN
	// protocols, omit renegotiation_info (no RFC 5746), ignore
	// TLS_FALLBACK_SCSV, and accept ALPN protocols.
	Compression, Heartbeat, EMS, NoSecureRenegotiation, IgnoreSCSV bool
	NPN, ALPN                                                      []string
}

// Server is a running fake server.
type Server struct {
	Addr string
	cfg  Config
	ln   net.Listener
	mu   sync.Mutex
	dhY  *big.Int
	ecdh []byte
}

// Start runs a server until the test ends.
func Start(t testing.TB, cfg Config) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: ln.Addr().String(), cfg: cfg, ln: ln}
	if s.cfg.DHPrime == nil {
		s.cfg.DHPrime = new(big.Int).Lsh(big.NewInt(1), 2047)
		s.cfg.DHPrime.Add(s.cfg.DHPrime, big.NewInt(1))
	}
	if s.cfg.SigAlgs == nil {
		s.cfg.SigAlgs = []uint16{0x0804, 0x0401, 0x0403}
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	return s
}

type hello struct {
	version         uint16
	suites          []uint16
	groups          []uint16
	sigAlgs         []uint16
	versions        []uint16
	grease          bool
	size            int
	sessionID       []byte
	sslv2           bool
	hasKeyShareExt  bool
	clientKeyShares int
	compression     []byte
	exts            map[uint16][]byte
	emptyLast       bool
}

func isGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func readHello(c net.Conn) (*hello, bool) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(c, head[:2]); err != nil {
		return nil, false
	}
	if head[0]&0x80 != 0 { // SSL 2.0
		n := int(head[0]&0x7f)<<8 | int(head[1])
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return nil, false
		}
		return &hello{sslv2: true}, true
	}
	if _, err := io.ReadFull(c, head[2:]); err != nil || head[0] != 22 {
		return nil, false
	}
	body := make([]byte, binary.BigEndian.Uint16(head[3:]))
	if _, err := io.ReadFull(c, body); err != nil || len(body) < 4+2+32+1 {
		return nil, false
	}
	h := &hello{size: 5 + len(body)}
	r := body[4:]
	h.version = binary.BigEndian.Uint16(r)
	r = r[2+32:]
	h.sessionID = r[1 : 1+int(r[0])]
	r = r[1+int(r[0]):]
	n := int(binary.BigEndian.Uint16(r))
	for i := 0; i < n; i += 2 {
		v := binary.BigEndian.Uint16(r[2+i:])
		h.grease = h.grease || isGrease(v)
		h.suites = append(h.suites, v)
	}
	r = r[2+n:]
	h.compression = r[1 : 1+int(r[0])]
	r = r[1+int(r[0]):]
	h.exts = map[uint16][]byte{}
	if len(r) < 2 {
		return h, true
	}
	exts := r[2 : 2+int(binary.BigEndian.Uint16(r))]
	for len(exts) >= 4 {
		typ := binary.BigEndian.Uint16(exts)
		l := int(binary.BigEndian.Uint16(exts[2:]))
		data := exts[4 : 4+l]
		exts = exts[4+l:]
		h.grease = h.grease || isGrease(typ)
		h.exts[typ] = data
		h.emptyLast = l == 0
		list16 := func(d []byte) []uint16 {
			var out []uint16
			for i := 0; i+1 < len(d); i += 2 {
				v := binary.BigEndian.Uint16(d[i:])
				h.grease = h.grease || isGrease(v)
				out = append(out, v)
			}
			return out
		}
		switch typ {
		case 10:
			h.groups = list16(data[2:])
		case 13:
			h.sigAlgs = list16(data[2:])
		case 43:
			h.versions = list16(data[1:])
		case 51:
			h.hasKeyShareExt = true
			h.clientKeyShares = int(binary.BigEndian.Uint16(data))
		}
	}
	return h, true
}

func first(pref, offered []uint16, serverOrder bool) (uint16, bool) {
	if serverOrder {
		for _, p := range pref {
			if slices.Contains(offered, p) {
				return p, true
			}
		}
		return 0, false
	}
	for _, o := range offered {
		if slices.Contains(pref, o) {
			return o, true
		}
	}
	return 0, false
}

func record(typ byte, version uint16, payload []byte) []byte {
	out := binary.BigEndian.AppendUint16([]byte{typ}, version)
	out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
	return append(out, payload...)
}

func handshake(typ byte, body []byte) []byte {
	n := len(body)
	return append([]byte{typ, byte(n >> 16), byte(n >> 8), byte(n)}, body...)
}

func alert(c net.Conn, desc byte) { _, _ = c.Write(record(21, 0x0303, []byte{2, desc})) }

func vec16(b []byte) []byte {
	return append([]byte{byte(len(b) >> 8), byte(len(b))}, b...)
}

func (s *Server) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	h, ok := readHello(c)
	if !ok {
		return
	}
	if h.sslv2 {
		if len(s.cfg.SSLv2) > 0 {
			var specs []byte
			for _, sp := range s.cfg.SSLv2 {
				specs = append(specs, binary.BigEndian.AppendUint32(nil, sp)[1:]...)
			}
			msg := []byte{4, 0, 1, 0, 2, 0, 0, byte(len(specs) >> 8), byte(len(specs)), 0, 16}
			msg = append(append(msg, specs...), make([]byte, 16)...)
			_, _ = c.Write(append([]byte{0x80 | byte(len(msg)>>8), byte(len(msg))}, msg...))
		}
		return
	}
	if (h.grease && s.cfg.GreaseIntolerant) || (h.size > 512 && s.cfg.SizeIntolerant) ||
		(h.version > 0x0303 && s.cfg.VersionIntolerant) ||
		(h.size-5 >= 256 && h.size-5 <= 511 && s.cfg.MediumIntolerant) ||
		(len(h.suites) > 128 && s.cfg.ManySuitesIntolerant) || (h.emptyLast && s.cfg.EmptyLastIntolerant) {
		return // intolerant servers drop the connection
	}

	// TLS 1.3, answered with a HelloRetryRequest (the client sent no key shares).
	if slices.Contains(h.versions, 0x0304) && len(s.cfg.Suites[0x0304]) > 0 {
		suite, ok1 := first(s.cfg.Suites[0x0304], h.suites, s.cfg.ServerOrder)
		group, ok2 := first(s.cfg.Groups13, h.groups, true)
		if !ok1 || !ok2 {
			alert(c, 40)
			return
		}
		var body bytes.Buffer
		body.Write([]byte{0x03, 0x03})
		body.Write([]byte{0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
			0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C})
		body.WriteByte(byte(len(h.sessionID)))
		body.Write(h.sessionID)
		body.Write(append(binary.BigEndian.AppendUint16(nil, suite), 0))
		exts := []byte{0, 43, 0, 2, 0x03, 0x04, 0, 51, 0, 2, byte(group >> 8), byte(group)}
		body.Write(vec16(exts))
		_, _ = c.Write(record(22, 0x0303, handshake(2, body.Bytes())))
		return
	}

	// TLS 1.2 and earlier: the newest supported version up to the client's.
	var version uint16
	for v := range s.cfg.Suites {
		if v <= 0x0303 && v <= h.version && v > version && len(s.cfg.Suites[v]) > 0 {
			version = v
		}
	}
	if h.version > 0x0303 { // a future version: negotiate our newest
		for v := range s.cfg.Suites {
			if v <= 0x0303 && v > version && len(s.cfg.Suites[v]) > 0 {
				version = v
			}
		}
	}
	if version == 0 {
		alert(c, 70) // protocol_version
		return
	}
	if slices.Contains(h.suites, tlsprobe.FallbackSCSV) && !s.cfg.IgnoreSCSV && version < s.newest() {
		alert(c, 86) // inappropriate_fallback
		return
	}
	suite, ok := first(s.cfg.Suites[version], h.suites, s.cfg.ServerOrder)
	if !ok {
		alert(c, 40)
		return
	}
	var ske []byte
	switch {
	case kind(suite).ECDHE():
		if s.cfg.Explicit && slices.Contains(h.groups, 0xFF01) && !slices.ContainsFunc(h.groups, func(g uint16) bool { return g < 0xFF00 }) {
			ske = []byte{1, 0, 0} // explicit_prime curve (parameters elided)
			break
		}
		curve, ok := first(s.cfg.Curves, h.groups, true)
		if !ok {
			alert(c, 40)
			return
		}
		ske = append([]byte{3, byte(curve >> 8), byte(curve), 65}, s.point()...)
	case kind(suite).DHE():
		ske = append(ske, vec16(s.cfg.DHPrime.Bytes())...)
		ske = append(ske, vec16([]byte{2})...)
		ske = append(ske, vec16(s.dhPublic().Bytes())...)
	}
	if ske != nil && version == 0x0303 {
		alg, ok := first(h.sigAlgs, s.cfg.SigAlgs, false)
		if !ok {
			alert(c, 40)
			return
		}
		ske = append(ske, byte(alg>>8), byte(alg))
	}
	if ske != nil {
		ske = append(ske, vec16(make([]byte, 64))...) // signature (not checked by the prober)
	}

	random := make([]byte, 32)
	_, _ = rand.Read(random)
	if version == 0x0303 && len(s.cfg.Suites[0x0304]) > 0 && !s.cfg.NoSentinel {
		copy(random[24:], "DOWNGRD\x01")
	}
	var body bytes.Buffer
	body.Write([]byte{byte(version >> 8), byte(version)})
	body.Write(random)
	body.WriteByte(0)
	compression := byte(0)
	if s.cfg.Compression && slices.Contains(h.compression, 1) {
		compression = 1
	}
	body.Write(append(binary.BigEndian.AppendUint16(nil, suite), compression))
	if version > 0x0300 {
		body.Write(vec16(s.extensions(h)))
	}
	flight := handshake(2, body.Bytes())
	cert := []byte{0, 0, 7, 0, 0, 4, 0x30, 0x02, 0x05, 0x00} // one (dummy) certificate
	flight = append(flight, handshake(11, cert)...)
	if ske != nil {
		flight = append(flight, handshake(12, ske)...)
	}
	flight = append(flight, handshake(14, nil)...)
	_, _ = c.Write(record(22, version, flight))
}

// newest is the newest version the server supports.
func (s *Server) newest() uint16 {
	var v uint16
	for x, suites := range s.cfg.Suites {
		if len(suites) > 0 && x > v {
			v = x
		}
	}
	return v
}

// extensions returns the ServerHello extensions for a TLS 1.0-1.2 hello.
func (s *Server) extensions(h *hello) []byte {
	var out []byte
	add := func(typ uint16, data []byte) {
		out = binary.BigEndian.AppendUint16(out, typ)
		out = append(out, vec16(data)...)
	}
	if !s.cfg.NoSecureRenegotiation {
		add(0xff01, []byte{0})
	}
	if _, ok := h.exts[23]; ok && s.cfg.EMS {
		add(23, nil)
	}
	if _, ok := h.exts[15]; ok && s.cfg.Heartbeat {
		add(15, []byte{1})
	}
	if _, ok := h.exts[0x3374]; ok && len(s.cfg.NPN) > 0 {
		var list []byte
		for _, p := range s.cfg.NPN {
			list = append(append(list, byte(len(p))), p...)
		}
		add(0x3374, list)
	}
	if data, ok := h.exts[16]; ok && len(data) > 3 {
		if proto := string(data[3 : 3+int(data[2])]); slices.Contains(s.cfg.ALPN, proto) {
			add(16, vec16(append([]byte{byte(len(proto))}, proto...)))
		}
	}
	return out
}

func kind(id uint16) tlsprobe.Suite {
	reg, _ := tlsprobe.Default()
	s, _ := reg.Suite(id)
	return s
}

func (s *Server) point() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ecdh != nil && s.cfg.ReuseECDH {
		return s.ecdh
	}
	p := make([]byte, 65)
	_, _ = rand.Read(p)
	p[0] = 4
	s.ecdh = p
	return p
}

func (s *Server) dhPublic() *big.Int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dhY != nil && s.cfg.ReuseDH {
		return s.dhY
	}
	y, _ := rand.Int(rand.Reader, s.cfg.DHPrime)
	s.dhY = y
	return y
}

// Names is a helper for test messages.
func Names(ids []uint16, name func(uint16) string) string {
	var out []string
	for _, id := range ids {
		out = append(out, name(id))
	}
	return strings.Join(out, ", ")
}
