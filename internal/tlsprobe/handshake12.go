package tlsprobe

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // TLS 1.0 and 1.1 PRF
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // TLS 1.0 and 1.1 PRF, and CBC suites' HMAC-SHA1
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"slices"
	"strings"
	"time"
)

// Session is a handshake the prober completed itself, so it can test what
// happens after one: renegotiation, resumption, tickets, and early data.
type Session struct {
	Version, Suite uint16
	Hello          *Response // the ServerHello

	// TLS 1.0 to 1.2.
	EMS                 bool   // extended master secret negotiated
	SecureRenegotiation bool   // renegotiation_info returned (RFC 5746)
	Ticket              []byte // from NewSessionTicket, if sent
	TicketLifetime      uint32 // seconds (a hint before TLS 1.3)

	// TLS 1.3.
	Tickets   []Ticket13
	Resumed   bool              // the server accepted the offered PSK
	EarlyData bool              // the server accepted early data
	SigAlg    uint16            // CertificateVerify signature scheme
	Encrypted map[uint16][]byte // EncryptedExtensions

	s            *sconn
	hello        Hello
	clientVerify []byte
	resumption   []byte // TLS 1.3 resumption_master_secret
	appData      []byte // sent to prompt tickets (Prober.AppData)
}

// Close closes the connection.
func (s *Session) Close() { _ = s.s.conn.Close() }

// suite12 describes how to complete a TLS 1.0-1.2 suite.
type suite12 struct {
	kx     string // RSA, DHE, or ECDHE
	keyLen int
	gcm    bool
	mac    func() hash.Hash // CBC suites' HMAC
	sha384 bool             // PRF and transcript hash (TLS 1.2)
}

// completable reports whether this package can complete a handshake with
// the suite (AES with RSA, DHE, or ECDHE key exchange), at version v.
func completable(s Suite, v uint16) (suite12, bool) {
	var p suite12
	switch s.KeyExchange {
	case "RSA":
		p.kx = "RSA"
	case "DHE_RSA", "DHE_DSS":
		p.kx = "DHE"
	case "ECDHE_RSA", "ECDHE_ECDSA":
		p.kx = "ECDHE"
	default:
		return p, false
	}
	var mode string
	switch {
	case strings.HasPrefix(s.Cipher, "AES_128_"):
		p.keyLen, mode = 16, strings.TrimPrefix(s.Cipher, "AES_128_")
	case strings.HasPrefix(s.Cipher, "AES_256_"):
		p.keyLen, mode = 32, strings.TrimPrefix(s.Cipher, "AES_256_")
	default:
		return p, false
	}
	switch mode {
	case "GCM_SHA256":
		p.gcm = true
	case "GCM_SHA384":
		p.gcm, p.sha384 = true, true
	case "CBC_SHA":
		p.mac = sha1.New
		return p, true
	case "CBC_SHA256":
		p.mac = sha256.New
	case "CBC_SHA384":
		p.mac, p.sha384 = sha512.New384, true
	default:
		return p, false
	}
	return p, v >= TLS12 // GCM and SHA-2 suites need TLS 1.2
}

// CompletableSuites lists the suites this package can complete at version v.
func (p *Prober) CompletableSuites(v uint16) []uint16 {
	var out []uint16
	for _, s := range p.reg.Suites {
		if _, ok := completable(s, v); ok {
			out = append(out, s.ID)
		}
	}
	return out
}

func pHash(h func() hash.Hash, secret, seed []byte, n int) []byte {
	mac := hmac.New(h, secret)
	mac.Write(seed)
	a := mac.Sum(nil)
	var out []byte
	for len(out) < n {
		mac.Reset()
		mac.Write(a)
		mac.Write(seed)
		out = mac.Sum(out)
		mac.Reset()
		mac.Write(a)
		a = mac.Sum(nil)
	}
	return out[:n]
}

// prf is the TLS PRF: P_SHA256 or P_SHA384 for TLS 1.2, P_MD5 XOR P_SHA1
// before it.
func prf(v uint16, sha384 bool, secret []byte, label string, seed []byte, n int) []byte {
	seed = append([]byte(label), seed...)
	if v >= TLS12 {
		if sha384 {
			return pHash(sha512.New384, secret, seed, n)
		}
		return pHash(sha256.New, secret, seed, n)
	}
	half := (len(secret) + 1) / 2
	a := pHash(md5.New, secret[:half], seed, n)
	b := pHash(sha1.New, secret[len(secret)-half:], seed, n)
	for i := range a {
		a[i] ^= b[i]
	}
	return a
}

func transcriptHash(v uint16, sha384 bool, data []byte) []byte {
	if v >= TLS12 {
		if sha384 {
			h := sha512.Sum384(data)
			return h[:]
		}
		h := sha256.Sum256(data)
		return h[:]
	}
	m := md5.Sum(data)  //nolint:gosec // TLS 1.0 and 1.1 handshake hash
	s := sha1.Sum(data) //nolint:gosec // TLS 1.0 and 1.1 handshake hash
	return append(m[:], s[:]...)
}

var curves = map[uint16]ecdh.Curve{29: ecdh.X25519(), 23: ecdh.P256(), 24: ecdh.P384(), 25: ecdh.P521()}

// ecdheGroups are the groups offered for full handshakes.
var ecdheGroups = []uint16{29, 23, 24, 25}

// errIncomplete reports a server that answered outside what the prober can
// complete (another suite or version than offered).
var errIncomplete = errors.New("tlsprobe: the server chose parameters the prober cannot complete")

func (p *Prober) open(ctx context.Context) (*sconn, func(), error) {
	conn, err := p.Dial(ctx)
	if err != nil {
		p.DialErr = err
		return nil, nil, err
	}
	p.Handshakes++
	_ = conn.SetDeadline(time.Now().Add(p.Timeout))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	return &sconn{conn: conn, version: TLS10}, func() { stop() }, nil
}

// Handshake12 completes a TLS 1.0, 1.1, or 1.2 handshake. h.Version is the
// highest version offered; h.Suites defaults to every suite the prober can
// complete, and h.Groups and h.SigAlgs to common values. The server's
// key exchange signature and certificate are not verified: the prober
// tests the server's behavior, not its identity.
func (p *Prober) Handshake12(ctx context.Context, h Hello) (*Session, error) {
	if h.ServerName == "" {
		h.ServerName = p.ServerName
	}
	if h.Suites == nil {
		h.Suites = p.CompletableSuites(h.Version)
	}
	if h.Groups == nil {
		h.Groups = ecdheGroups
	}
	if h.SigAlgs == nil {
		h.SigAlgs = defaultSigAlgs
	}
	s, stop, err := p.open(ctx)
	if err != nil {
		return nil, err
	}
	sess, err := p.handshake12(s, h)
	stop()
	if err != nil {
		_ = s.conn.Close()
		return nil, err
	}
	return sess, nil
}

// flight12 is a TLS 1.0-1.2 handshake up to the server's ServerHelloDone,
// with the connection still open.
type flight12 struct {
	s             *sconn
	clientRandom  []byte
	hello         *Response
	certs         [][]byte
	kx            *KeyExchange
	certRequested bool
}

// begin12 sends h and reads the server's first flight, through
// ServerHelloDone. The server must choose an offered suite and a version
// from TLS 1.0 to h.Version.
func (p *Prober) begin12(s *sconn, h Hello) (*flight12, error) {
	msg, clientRandom := h.message()
	s.transcript = append(s.transcript, msg...)
	if _, err := s.conn.Write(wrapRecord(recordHandshake, h.recordVersion(), msg)); err != nil {
		return nil, err
	}
	raw, err := s.readMessage()
	if err != nil {
		return nil, err
	}
	if raw[0] != msgServerHello {
		return nil, ErrNoHandshake
	}
	s.transcript = append(s.transcript, raw...)
	hello, err := parseServerHello(raw[4:])
	if err != nil {
		return nil, err
	}
	if hello.Version > h.Version || hello.Version < TLS10 || !slices.Contains(h.Suites, hello.Suite) {
		return nil, errIncomplete
	}
	s.version = hello.Version
	f := &flight12{s: s, clientRandom: clientRandom, hello: hello}
	for {
		raw, err := s.readMessage()
		if err != nil {
			return nil, err
		}
		s.transcript = append(s.transcript, raw...)
		switch raw[0] {
		case msgCertificate:
			f.certs = parseCertificates(raw[4:])
			hello.Certificates = f.certs
		case msgServerKeyExchange:
			f.kx = parseKeyExchange(raw[4:], hello)
		case msgCertificateRequest:
			f.certRequested = true
		case msgServerHelloDone:
			return f, nil
		}
	}
}

func (p *Prober) handshake12(s *sconn, h Hello) (*Session, error) {
	f, err := p.begin12(s, h)
	if err != nil {
		return nil, err
	}
	hello, clientRandom, certs, kx, certRequested := f.hello, f.clientRandom, f.certs, f.kx, f.certRequested
	suite, _ := p.reg.Suite(hello.Suite)
	params, ok := completable(suite, hello.Version)
	if !ok {
		return nil, errIncomplete
	}
	sess := &Session{Version: hello.Version, Suite: hello.Suite, Hello: hello, s: s, hello: h}
	_, sess.EMS = hello.Extensions[extEMS]
	_, sess.SecureRenegotiation = hello.Extensions[extRenegotiationInfo]
	sess.EMS = sess.EMS && h.EMS

	if certRequested {
		if err := s.writeMessage(handshakeMessage(msgCertificate, []byte{0, 0, 0})); err != nil {
			return nil, err
		}
	}
	pms, cke, err := clientKeyExchange(params.kx, h.Version, kx, certs)
	if err != nil {
		return nil, err
	}
	if err := s.writeMessage(handshakeMessage(msgClientKeyExchange, cke)); err != nil {
		return nil, err
	}

	var master []byte
	if sess.EMS {
		master = prf(s.version, params.sha384, pms, "extended master secret", transcriptHash(s.version, params.sha384, s.transcript), 48)
	} else {
		master = prf(s.version, params.sha384, pms, "master secret", append(append([]byte{}, clientRandom...), hello.Random...), 48)
	}
	client, server := keys12(s.version, params, master, clientRandom, hello.Random)

	sess.clientVerify = prf(s.version, params.sha384, master, "client finished", transcriptHash(s.version, params.sha384, s.transcript), 12)
	if err := s.writeRecord(recordCCS, []byte{1}); err != nil {
		return nil, err
	}
	s.out = client
	if err := s.writeMessage(handshakeMessage(msgFinished, sess.clientVerify)); err != nil {
		return nil, err
	}
	s.pendingIn = server
	for {
		raw, err := s.readMessage()
		if err != nil {
			return nil, err
		}
		switch raw[0] {
		case msgNewSessionTicket:
			r := &reader{b: raw[4:]}
			lifetime := r.take(4)
			ticket := r.vec16()
			if !r.bad {
				sess.TicketLifetime, sess.Ticket = binary.BigEndian.Uint32(lifetime), ticket
			}
			s.transcript = append(s.transcript, raw...)
		case msgFinished:
			want := prf(s.version, params.sha384, master, "server finished", transcriptHash(s.version, params.sha384, s.transcript), 12)
			if !hmac.Equal(raw[4:], want) {
				return nil, fmt.Errorf("tlsprobe: server Finished did not verify")
			}
			return sess, nil
		}
	}
}

func clientKeyExchange(kxType string, offered uint16, kx *KeyExchange, certs [][]byte) (pms, body []byte, err error) {
	switch kxType {
	case "ECDHE":
		if kx == nil || kx.DH || kx.Explicit || curves[kx.Group] == nil {
			return nil, nil, errIncomplete
		}
		curve := curves[kx.Group]
		priv, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		peer, err := curve.NewPublicKey(kx.Point)
		if err != nil {
			return nil, nil, errIncomplete
		}
		if pms, err = priv.ECDH(peer); err != nil {
			return nil, nil, errIncomplete
		}
		pub := priv.PublicKey().Bytes()
		return pms, append([]byte{byte(len(pub))}, pub...), nil //nolint:gosec // at most 133 bytes
	case "DHE":
		if kx == nil || !kx.DH || kx.P.Sign() <= 0 {
			return nil, nil, errIncomplete
		}
		x, err := rand.Int(rand.Reader, new(big.Int).Sub(kx.P, big.NewInt(2)))
		if err != nil {
			return nil, nil, err
		}
		x.Add(x, big.NewInt(1))
		yc := new(big.Int).Exp(kx.G, x, kx.P).Bytes()
		pms = new(big.Int).Exp(kx.Y, x, kx.P).Bytes()
		return pms, append(binary.BigEndian.AppendUint16(nil, uint16(len(yc))), yc...), nil //nolint:gosec // DH values are under 64 KB
	case "RSA":
		if len(certs) == 0 {
			return nil, nil, errIncomplete
		}
		cert, err := x509.ParseCertificate(certs[0])
		if err != nil {
			return nil, nil, errIncomplete
		}
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, nil, errIncomplete
		}
		pms = make([]byte, 48)
		_, _ = rand.Read(pms)
		binary.BigEndian.PutUint16(pms, offered)
		enc, err := rsa.EncryptPKCS1v15(rand.Reader, pub, pms) //nolint:staticcheck // RSA key exchange is PKCS#1 v1.5
		if err != nil {
			return nil, nil, err
		}
		return pms, append(binary.BigEndian.AppendUint16(nil, uint16(len(enc))), enc...), nil //nolint:gosec // RSA ciphertexts are under 64 KB
	}
	return nil, nil, errIncomplete
}

func keys12(v uint16, p suite12, master, clientRandom, serverRandom []byte) (client, server *cipherState) {
	macLen, ivLen := 0, 4
	if !p.gcm {
		macLen, ivLen = p.mac().Size(), aes.BlockSize
	}
	kb := prf(v, p.sha384, master, "key expansion", append(append([]byte{}, serverRandom...), clientRandom...), 2*(macLen+p.keyLen+ivLen))
	take := func(n int) []byte { out := kb[:n]; kb = kb[n:]; return out }
	cMAC, sMAC := take(macLen), take(macLen)
	cKey, sKey := take(p.keyLen), take(p.keyLen)
	cIV, sIV := take(ivLen), take(ivLen)
	mk := func(key, iv, mac []byte) *cipherState {
		cs := &cipherState{version: v, iv: append([]byte{}, iv...)}
		if p.gcm {
			cs.aead = newGCM(key)
			return cs
		}
		cs.block, _ = aes.NewCipher(key)
		cs.mac, cs.macKey = p.mac, mac
		return cs
	}
	return mk(cKey, cIV, cMAC), mk(sKey, sIV, sMAC)
}

// Renegotiate starts a client-initiated renegotiation on a TLS 1.2 or
// earlier session, reporting whether the server went ahead (answered with a
// ServerHello). A server that refuses sends a no_renegotiation alert, closes
// the connection, or ignores the request.
func (s *Session) Renegotiate() (bool, error) {
	if s.Version > TLS12 {
		return false, errors.New("tlsprobe: TLS 1.3 has no renegotiation")
	}
	h := s.hello
	h.Version, h.Random, h.SessionID = s.Version, nil, []byte{}
	h.RenegotiationInfo = s.clientVerify
	h.SessionTicket, h.Ticket = false, nil
	msg, _ := h.message()
	_ = s.s.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := s.s.writeRecord(recordHandshake, msg); err != nil {
		return false, nil // the server closed the connection
	}
	for {
		raw, err := s.s.readMessage()
		switch {
		case errors.Is(err, errAppData):
			continue
		case err != nil:
			return false, nil
		case raw[0] == msgServerHello:
			return true, nil
		}
	}
}

// Resumes reports whether the server resumes the session from a new
// connection: by session ID, or (byTicket) by the session ticket. Only the
// server's first flight is read: a resumed handshake echoes the session ID
// the client sent and skips the certificate.
func (p *Prober) Resumes(ctx context.Context, sess *Session, byTicket bool) (bool, error) {
	h := sess.hello
	h.Version, h.Suites, h.Random = sess.Version, []uint16{sess.Suite}, nil
	h.SessionTicket, h.Ticket = false, nil
	if byTicket {
		if sess.Ticket == nil {
			return false, nil
		}
		h.Ticket, h.SessionID = sess.Ticket, nil // a fresh ID, which the server echoes if it resumes
		h.SessionID = make([]byte, 32)
		_, _ = rand.Read(h.SessionID)
	} else {
		if len(sess.Hello.SessionID) == 0 {
			return false, nil
		}
		h.SessionID = sess.Hello.SessionID
	}
	resp, err := p.Hello(ctx, h)
	if err != nil {
		if p.refused(err) {
			return false, nil
		}
		return false, err
	}
	return bytes.Equal(resp.SessionID, h.SessionID) && resp.Certificates == nil, nil
}
