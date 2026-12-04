package tlsprobe

import (
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"slices"
	"time"
)

// Ticket13 is a TLS 1.3 session ticket (NewSessionTicket).
type Ticket13 struct {
	Lifetime     uint32 // seconds
	AgeAdd       uint32
	Nonce        []byte
	Ticket       []byte
	MaxEarlyData uint32 // bytes of early data the server will accept; 0 for none

	received   time.Time
	suite      uint16
	resumption []byte // resumption_master_secret
}

// suites13 are the TLS 1.3 suites the prober can complete.
var suites13 = map[uint16]struct {
	hash   func() hash.Hash
	keyLen int
}{
	0x1301: {sha256.New, 16},    // TLS_AES_128_GCM_SHA256
	0x1302: {sha512.New384, 32}, // TLS_AES_256_GCM_SHA384
}

// ticketWait bounds the wait for NewSessionTicket after the handshake; once
// one arrives, the wait for more is short.
var ticketWait, moreTicketsWait = 3 * time.Second, 300 * time.Millisecond

func expandLabel(h func() hash.Hash, secret []byte, label string, context []byte, n int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))       //nolint:gosec // at most 48
	info = append(info, byte(6+len(label)))                     //nolint:gosec // short labels
	info = append(append(info, "tls13 "...), label...)          //
	info = append(append(info, byte(len(context))), context...) //nolint:gosec // hashes and nonces
	out, err := hkdf.Expand(h, secret, string(info), n)
	if err != nil {
		panic(err) // lengths are fixed and valid
	}
	return out
}

func extract(h func() hash.Hash, secret, salt []byte) []byte {
	out, err := hkdf.Extract(h, secret, salt)
	if err != nil {
		panic(err)
	}
	return out
}

func hashOf(h func() hash.Hash, data []byte) []byte {
	x := h()
	x.Write(data)
	return x.Sum(nil)
}

func deriveSecret(h func() hash.Hash, secret []byte, label string, transcript []byte) []byte {
	return expandLabel(h, secret, label, hashOf(h, transcript), h().Size())
}

func finishedMAC(h func() hash.Hash, base, transcript []byte) []byte {
	mac := hmac.New(h, expandLabel(h, base, "finished", nil, h().Size()))
	mac.Write(hashOf(h, transcript))
	return mac.Sum(nil)
}

func trafficState(h func() hash.Hash, keyLen int, secret []byte) *cipherState {
	return &cipherState{tls13: true, aead: newGCM(expandLabel(h, secret, "key", nil, keyLen)), iv: expandLabel(h, secret, "iv", nil, 12)}
}

// Handshake13 completes a TLS 1.3 handshake with x25519 or secp256r1 and an
// AES-GCM suite (ReadTickets then collects session tickets). With psk set, it
// offers that ticket for resumption (and early data, if h.EarlyData) and
// stops after the server's Finished, without sending any early data or its
// own Finished. The certificate and its signature are not verified.
func (p *Prober) Handshake13(ctx context.Context, h Hello, psk *Ticket13) (*Session, error) {
	if h.ServerName == "" {
		h.ServerName = p.ServerName
	}
	h.Version, h.Versions = TLS12, []uint16{TLS13}
	if h.Suites == nil {
		h.Suites = []uint16{0x1301, 0x1302}
	}
	if psk != nil {
		h.Suites = []uint16{psk.suite}
	}
	if h.SigAlgs == nil {
		h.SigAlgs = defaultSigAlgs
	}
	keys := map[uint16]*ecdh.PrivateKey{}
	h.Groups, h.KeyShares = []uint16{29, 23}, nil
	for _, g := range h.Groups {
		k, err := curves[g].GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		keys[g] = k
		h.KeyShares = append(h.KeyShares, KeyShare{Group: g, Data: k.PublicKey().Bytes()})
	}
	var pskSecret []byte
	if psk != nil {
		hf := suites13[psk.suite].hash
		pskSecret = expandLabel(hf, psk.resumption, "resumption", psk.Nonce, hf().Size())
		age := uint32(time.Since(psk.received).Milliseconds()) + psk.AgeAdd //nolint:gosec // ticket ages wrap by design
		h.PSK = &PSKOffer{Identity: psk.Ticket, Age: age, BinderLen: hf().Size()}
	}

	s, stop, err := p.open(ctx)
	if err != nil {
		return nil, err
	}
	defer stop()
	sess, err := p.handshake13(s, h, keys, psk, pskSecret)
	if err != nil {
		_ = s.conn.Close()
		return nil, err
	}
	sess.appData = p.AppData
	return sess, nil
}

func (p *Prober) handshake13(s *sconn, h Hello, keys map[uint16]*ecdh.PrivateKey, psk *Ticket13, pskSecret []byte) (*Session, error) {
	msg, _ := h.message()
	if psk != nil {
		hf := suites13[psk.suite].hash
		early := extract(hf, pskSecret, nil)
		binderKey := deriveSecret(hf, early, "res binder", nil)
		truncated := msg[:len(msg)-(2+1+h.PSK.BinderLen)]
		copy(msg[len(msg)-h.PSK.BinderLen:], finishedMAC(hf, binderKey, truncated))
	}
	s.transcript = append(s.transcript, msg...)
	if _, err := s.conn.Write(wrapRecord(recordHandshake, TLS10, msg)); err != nil {
		return nil, err
	}
	raw, err := s.readMessage()
	if err != nil {
		return nil, err
	}
	if raw[0] != msgServerHello {
		return nil, ErrNoHandshake
	}
	hello, err := parseServerHello(raw[4:])
	if err != nil {
		return nil, err
	}
	if hello.Retry {
		return nil, fmt.Errorf("tlsprobe: the server asked for group %d, which the prober does not offer: %w", hello.Group, errIncomplete)
	}
	params, ok := suites13[hello.Suite]
	if hello.Version != TLS13 || !ok || !slices.Contains(h.Suites, hello.Suite) {
		return nil, errIncomplete
	}
	s.transcript = append(s.transcript, raw...)
	s.version = TLS12
	sess := &Session{Version: TLS13, Suite: hello.Suite, Hello: hello, s: s, hello: h, Encrypted: map[uint16][]byte{}}
	_, sess.Resumed = hello.Extensions[extPreSharedKey]

	ks := &reader{b: hello.Extensions[extKeyShare]}
	group := uint16(ks.u16()) //nolint:gosec // 16-bit field
	share := ks.vec16()
	priv := keys[group]
	if ks.bad || priv == nil {
		return nil, errIncomplete
	}
	peer, err := priv.Curve().NewPublicKey(share)
	if err != nil {
		return nil, errIncomplete
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return nil, errIncomplete
	}

	hf := params.hash
	zeros := make([]byte, hf().Size())
	ikm := zeros
	if sess.Resumed {
		ikm = pskSecret
	}
	early := extract(hf, ikm, nil)
	hsSecret := extract(hf, shared, deriveSecret(hf, early, "derived", nil))
	cHS := deriveSecret(hf, hsSecret, "c hs traffic", s.transcript)
	sHS := deriveSecret(hf, hsSecret, "s hs traffic", s.transcript)
	s.in = trafficState(hf, params.keyLen, sHS)

	certRequested := false
	for done := false; !done; {
		raw, err := s.readMessage()
		if err != nil {
			return nil, err
		}
		switch raw[0] {
		case msgEncryptedExtensions:
			r := &reader{b: raw[4:]}
			exts := &reader{b: r.vec16()}
			for len(exts.b) >= 4 && !exts.bad {
				typ := uint16(exts.u16()) //nolint:gosec // 16-bit field
				sess.Encrypted[typ] = exts.vec16()
			}
			_, sess.EarlyData = sess.Encrypted[extEarlyData]
		case msgCertificateRequest:
			certRequested = true
		case msgCertificateVerify:
			if len(raw) >= 6 {
				sess.SigAlg = binary.BigEndian.Uint16(raw[4:])
			}
		case msgFinished:
			if !hmac.Equal(raw[4:], finishedMAC(hf, sHS, s.transcript)) {
				return nil, errors.New("tlsprobe: server Finished did not verify")
			}
			done = true
		}
		s.transcript = append(s.transcript, raw...)
	}
	if psk != nil {
		return sess, nil // resumption probes stop here
	}

	master := extract(hf, zeros, deriveSecret(hf, hsSecret, "derived", nil))
	cAP := deriveSecret(hf, master, "c ap traffic", s.transcript)
	sAP := deriveSecret(hf, master, "s ap traffic", s.transcript)
	if err := s.writeRecord(recordCCS, []byte{1}); err != nil { // middlebox compatibility
		return nil, err
	}
	s.out = trafficState(hf, params.keyLen, cHS)
	if certRequested {
		if err := s.writeMessage(handshakeMessage(msgCertificate, []byte{0, 0, 0, 0})); err != nil {
			return nil, err
		}
	}
	if err := s.writeMessage(handshakeMessage(msgFinished, finishedMAC(hf, cHS, s.transcript))); err != nil {
		return nil, err
	}
	resumption := deriveSecret(hf, master, "res master", s.transcript)
	s.in, s.out = trafficState(hf, params.keyLen, sAP), trafficState(hf, params.keyLen, cAP)

	sess.resumption = resumption
	return sess, nil
}

// ReadTickets waits briefly for the server's NewSessionTicket messages after
// a TLS 1.3 handshake, adding them to Tickets. It first sends the prober's
// AppData, if set.
func (sess *Session) ReadTickets() {
	s := sess.s
	if sess.resumption == nil {
		return
	}
	if sess.appData != nil {
		_ = s.writeRecord(recordAppData, sess.appData)
	}
	_ = s.conn.SetDeadline(time.Now().Add(ticketWait))
	for {
		raw, err := s.readMessage()
		if errors.Is(err, errAppData) {
			continue // the response to AppData
		}
		if err != nil {
			break // timeout or close: no more tickets
		}
		if raw[0] != msgNewSessionTicket {
			continue
		}
		r := &reader{b: raw[4:]}
		t := Ticket13{received: time.Now(), suite: sess.Suite, resumption: sess.resumption}
		if b := r.take(8); b != nil {
			t.Lifetime, t.AgeAdd = binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])
		}
		t.Nonce, t.Ticket = r.vec8(), r.vec16()
		exts := &reader{b: r.vec16()}
		for len(exts.b) >= 4 && !exts.bad {
			typ, data := exts.u16(), exts.vec16()
			if typ == extEarlyData && len(data) == 4 {
				t.MaxEarlyData = binary.BigEndian.Uint32(data)
			}
		}
		if r.bad {
			break
		}
		sess.Tickets = append(sess.Tickets, t)
		_ = s.conn.SetDeadline(time.Now().Add(moreTicketsWait))
	}
}
