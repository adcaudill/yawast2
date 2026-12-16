package tlsprobe

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// flaws selects the vulnerabilities the test server has.
type flaws struct {
	heartbleed     bool // echo heartbeats without checking the claimed length
	ccs            bool // accept ChangeCipherSpec before the key exchange
	ticketbleed    bool // echo a 32-byte session ID when resuming from a ticket
	robot          bool // reject bad PKCS#1 premaster secrets with their own alert (a weak oracle)
	robotStrong    bool // ... checking only the 00 02 header (a strong oracle)
	poodleTLS      bool // check only the padding length byte, not the padding bytes
	zeroLengthMAC  bool // a record of all padding draws a different alert (CVE-2016-2107)
	lenientUnknown bool // accept unknown ALPN protocols and server names
}

const testSuite = 0x002F // TLS_RSA_WITH_AES_128_CBC_SHA

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
	testCert    []byte
)

func serverKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	testKeyOnce.Do(func() {
		var err error
		if testKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vuln.test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		if testCert, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &testKey.PublicKey, testKey); err != nil {
			panic(err)
		}
	})
	return testKey, testCert
}

// startVulnServer runs a minimal TLS 1.2 server (RSA key exchange,
// AES-128-CBC-SHA) with the given flaws, returning a prober for it.
func startVulnServer(t *testing.T, f flaws) *Prober {
	t.Helper()
	key, cert := serverKey(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveVuln(c, f, key, cert)
		}
	}()
	addr := ln.Addr().String()
	p, err := New(func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }, "vuln.test")
	if err != nil {
		t.Fatal(err)
	}
	p.Timeout = 5 * time.Second
	return p
}

type clientHello struct {
	random, sessionID []byte
	exts              map[uint16][]byte
}

func parseClientHello(msg []byte) *clientHello {
	r := &reader{b: msg[4:]}
	r.take(2)
	h := &clientHello{random: r.take(32), sessionID: r.vec8(), exts: map[uint16][]byte{}}
	r.vec16()
	r.vec8()
	exts := &reader{b: r.vec16()}
	for len(exts.b) >= 4 && !exts.bad {
		typ := uint16(exts.u16())
		h.exts[typ] = exts.vec16()
	}
	return h
}

func serveVuln(c net.Conn, f flaws, key *rsa.PrivateKey, cert []byte) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	s := &sconn{conn: c, version: TLS12}
	alert := func(desc byte) { _ = s.writeRecord(recordAlert, []byte{2, desc}) }
	raw, err := s.readMessage()
	if err != nil || raw[0] != msgClientHello {
		return
	}
	ch := parseClientHello(raw)
	if (ch.exts[extALPN] != nil && !f.lenientUnknown) || (bytes.Contains(ch.exts[extServerName], []byte(unknownName)) && !f.lenientUnknown) {
		alert(120)
		return
	}
	s.transcript = append(s.transcript, raw...)

	serverHello := func(sessionID []byte, exts []byte) []byte {
		body := binary.BigEndian.AppendUint16(nil, TLS12)
		random := make([]byte, 32)
		_, _ = rand.Read(random)
		body = append(append(body, random...), byte(len(sessionID)))
		body = append(body, sessionID...)
		body = append(binary.BigEndian.AppendUint16(body, testSuite), 0)
		body = append(binary.BigEndian.AppendUint16(body, uint16(len(exts))), exts...)
		return handshakeMessage(msgServerHello, body)
	}
	if ticket := ch.exts[extSessionTicket]; len(ticket) > 0 { // resumption: first flight only
		id := ch.sessionID
		if f.ticketbleed {
			id = append(append([]byte{}, id...), bytes.Repeat([]byte{0xAA}, 32-len(id))...) // "memory"
		}
		_ = s.writeRecord(recordHandshake, serverHello(id, nil))
		_ = s.writeRecord(recordCCS, []byte{1})
		return
	}

	var exts []byte
	ext := func(typ uint16, data []byte) {
		exts = binary.BigEndian.AppendUint16(exts, typ)
		exts = append(binary.BigEndian.AppendUint16(exts, uint16(len(data))), data...)
	}
	ext(extRenegotiationInfo, []byte{0})
	if _, ok := ch.exts[extHeartbeat]; ok && f.heartbleed {
		ext(extHeartbeat, []byte{1})
	}
	_, wantTicket := ch.exts[extSessionTicket]
	if wantTicket {
		ext(extSessionTicket, nil)
	}
	sessionID := make([]byte, 32)
	_, _ = rand.Read(sessionID)
	certMsg := append([]byte{0, byte((len(cert) + 3) >> 8), byte(len(cert) + 3)}, 0, byte(len(cert)>>8), byte(len(cert)))
	certMsg = append(certMsg, cert...)
	serverRandom := []byte(nil)
	for _, m := range [][]byte{serverHello(sessionID, exts), handshakeMessage(msgCertificate, certMsg), handshakeMessage(msgServerHelloDone, nil)} {
		if m[0] == msgServerHello {
			serverRandom = m[6:38]
		}
		_ = s.writeMessage(m)
	}

	// Before the key exchange: heartbeats and early ChangeCipherSpecs.
	earlyCCS := 0
	var pms []byte
	badPMS := false
	for pms == nil && !badPMS {
		typ, payload, err := s.readRecord()
		if err != nil {
			return
		}
		switch typ {
		case recordHeartbeat:
			if f.heartbleed && len(payload) >= 3 {
				n := int(binary.BigEndian.Uint16(payload[1:]))
				echo := slices.Concat(payload[3:], make([]byte, 64)) // what lies beyond is "memory"
				// As OpenSSL during the handshake: a response under 4 KiB
				// waits in its write buffer for a flush that never comes.
				if 5+3+n+16 < 4096 {
					continue
				}
				_ = s.writeRecord(recordHeartbeat, append([]byte{2, payload[1], payload[2]}, echo[:n]...))
			}
		case recordCCS:
			if !f.ccs {
				alert(10)
				return
			}
			if earlyCCS++; earlyCCS == 2 {
				alert(20)
				return
			}
		case recordHandshake:
			s.hs = append(s.hs, payload...)
			if len(s.hs) < 4 || s.hs[0] != msgClientKeyExchange {
				return
			}
			msg := append([]byte{}, s.hs...)
			s.hs = nil
			s.transcript = append(s.transcript, msg...)
			ct := msg[6:]
			m := new(big.Int).Exp(new(big.Int).SetBytes(ct), key.D, key.N).FillBytes(make([]byte, key.Size()))
			k := len(m)
			switch {
			case m[0] == 0 && m[1] == 2 && m[k-49] == 0 && bytes.IndexByte(m[2:k-49], 0) < 0 && m[k-48] == 3 && m[k-47] == 3:
				pms = m[k-48:]
			case f.robotStrong && (m[0] != 0 || m[1] != 2):
				alert(51)
				return
			case f.robot:
				alert(51) // decrypt_error: the oracle
				return
			default:
				pms = make([]byte, 48) // RFC 5246 §7.4.7.1: continue with a random secret
				_, _ = rand.Read(pms)
			}
		}
	}

	params, _ := completable(Suite{KeyExchange: "RSA", Cipher: "AES_128_CBC_SHA"}, TLS12)
	master := prf(TLS12, false, pms, "master secret", append(append([]byte{}, ch.random...), serverRandom...), 48)
	client, server := keys12(TLS12, params, master, ch.random, serverRandom)
	s.pendingIn = client
	raw, err = s.readMessage() // client Finished (after its ChangeCipherSpec)
	if err != nil {
		if errors.Is(err, errBadRecord) {
			alert(20)
		}
		return
	}
	want := prf(TLS12, false, master, "client finished", transcriptHash(TLS12, false, s.transcript), 12)
	if raw[0] != msgFinished || !hmac.Equal(raw[4:], want) {
		alert(20)
		return
	}
	s.transcript = append(s.transcript, raw...)
	if wantTicket {
		_ = s.writeMessage(handshakeMessage(msgNewSessionTicket, []byte{0, 0, 1, 0x2C, 0, 6, 'T', 'I', 'C', 'K', 'E', 'T'}))
	}
	_ = s.writeRecord(recordCCS, []byte{1})
	s.out = server
	_ = s.writeMessage(handshakeMessage(msgFinished, prf(TLS12, false, master, "server finished", transcriptHash(TLS12, false, s.transcript), 12)))

	// Application data, checked as configured.
	for {
		hdr := make([]byte, 5)
		if err := ioReadFull(c, hdr); err != nil {
			return
		}
		payload := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
		if err := ioReadFull(c, payload); err != nil {
			return
		}
		data, desc := lenientOpen(client, hdr, payload, f)
		if desc != 0 {
			s.out = server
			alert(desc)
			return
		}
		if bytes.HasPrefix(data, []byte("HEAD")) {
			_ = s.writeRecord(recordAppData, []byte("HTTP/1.1 200 OK\r\n\r\n"))
		}
	}
}

func ioReadFull(c net.Conn, b []byte) error {
	_, err := io.ReadFull(c, b)
	return err
}

// lenientOpen decrypts a CBC record, checking padding and MAC as a server
// with the given flaws would, and returns the data or an alert.
func lenientOpen(c *cipherState, hdr, payload []byte, f flaws) ([]byte, byte) {
	seq := c.nextSeq()
	bs := aes.BlockSize
	iv, ct := payload[:bs], payload[bs:]
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(c.block, iv).CryptBlocks(plain, ct)
	padLen := int(plain[len(plain)-1])
	macLen := c.mac().Size()
	if padLen+1+macLen > len(plain) {
		if f.zeroLengthMAC && padLen+1 == len(plain) {
			return nil, 22 // record_overflow: the different reaction
		}
		return nil, 20
	}
	if !f.poodleTLS {
		for _, b := range plain[len(plain)-padLen-1:] {
			if int(b) != padLen {
				return nil, 20
			}
		}
	}
	data := plain[:len(plain)-padLen-1-macLen]
	if !hmac.Equal(plain[len(data):len(data)+macLen], c.cbcMAC(seq, hdr[0], data)) {
		return nil, 20
	}
	return data, 0
}

var appData = []byte("HEAD / HTTP/1.1\r\nHost: vuln.test\r\n\r\n")

func TestVulnServerHandshake(t *testing.T) {
	t.Parallel()
	p := startVulnServer(t, flaws{})
	sess, err := p.Handshake12(context.Background(), Hello{Version: TLS12, SessionTicket: true})
	if err != nil {
		t.Fatal(err)
	}
	sess.Close()
	if string(sess.Ticket) != "TICKET" {
		t.Errorf("ticket %q", sess.Ticket)
	}
}

func TestHeartbleed(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{false, true} {
		p := startVulnServer(t, flaws{heartbleed: vulnerable})
		applicable, got, err := p.Heartbleed(context.Background(), TLS12, []uint16{testSuite})
		if err != nil || applicable != vulnerable || got != vulnerable {
			t.Errorf("vulnerable %v: applicable %v, detected %v, %v", vulnerable, applicable, got, err)
		}
	}
}

func TestCCSInjection(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{false, true} {
		p := startVulnServer(t, flaws{ccs: vulnerable})
		got, r, err := p.CCSInjection(context.Background(), TLS12, []uint16{testSuite})
		if err != nil || got != vulnerable {
			t.Errorf("vulnerable %v: detected %v (%s), %v", vulnerable, got, r, err)
		}
	}
}

func TestTicketbleed(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{false, true} {
		p := startVulnServer(t, flaws{ticketbleed: vulnerable})
		got, err := p.Ticketbleed(context.Background(), TLS12, testSuite, []byte("TICKET"))
		if err != nil || got != vulnerable {
			t.Errorf("vulnerable %v: detected %v, %v", vulnerable, got, err)
		}
	}
}

func TestROBOT(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		f                  flaws
		vulnerable, strong bool
	}{{flaws{}, false, false}, {flaws{robot: true}, true, false}, {flaws{robotStrong: true}, true, true}} {
		p := startVulnServer(t, c.f)
		res, err := p.ROBOT(context.Background(), TLS12, []uint16{testSuite})
		if err != nil || res.Vulnerable != c.vulnerable || res.Strong != c.strong || res.Inconclusive {
			t.Errorf("%+v: %+v, %v", c.f, res, err)
		}
	}
}

// TestROBOTFlakyPath: a path that drops every third connection without a
// word, before the server answers. With retries the oracle is still found;
// without them, the probe gives up.
func TestROBOTFlakyPath(t *testing.T) {
	t.Parallel()
	for _, retries := range []int{2, 0} {
		p := startVulnServer(t, flaws{robotStrong: true})
		// The dropper reads what the client sends, then closes: no alert.
		drop, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = drop.Close() })
		go func() {
			for {
				c, err := drop.Accept()
				if err != nil {
					return
				}
				_, _ = c.Read(make([]byte, 4096))
				_ = c.Close()
			}
		}()
		dial, n := p.Dial, 0
		p.Dial = func(ctx context.Context) (net.Conn, error) {
			if n++; n%3 == 0 {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", drop.Addr().String())
			}
			return dial(ctx)
		}
		p.SilentRetries = retries
		res, err := p.ROBOT(context.Background(), TLS12, []uint16{testSuite})
		if retries > 0 && (err != nil || !res.Vulnerable || !res.Strong) {
			t.Errorf("with retries: %+v, %v", res, err)
		}
		if retries == 0 && err == nil {
			t.Errorf("without retries, a dropped connection didn't stop the probe: %+v", res)
		}
	}
}

func TestPaddingOracle(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		f              flaws
		poodle, oracle bool
	}{
		{"correct", flaws{}, false, false},
		{"POODLE-TLS", flaws{poodleTLS: true}, true, false},
		{"zero-length oracle", flaws{zeroLengthMAC: true}, false, true},
	}
	for _, c := range cases {
		p := startVulnServer(t, c.f)
		p.AppData = appData
		res, err := p.PaddingOracle(context.Background(), TLS12, []uint16{testSuite})
		if err != nil || res.POODLETLS != c.poodle || res.Oracle != c.oracle || res.Inconclusive {
			t.Errorf("%s: %+v, %v", c.name, res, err)
		}
		if want := map[bool]string{true: "CVE-2016-2107 (OpenSSL's AES-NI CBC code)"}[c.f.zeroLengthMAC]; res != nil && res.Known != want {
			t.Errorf("%s: known %q, want %q", c.name, res.Known, want)
		}
	}
}

func TestALPACA(t *testing.T) {
	t.Parallel()
	res := &Result{Versions: []uint16{TLS12}, Suites: map[uint16][]uint16{TLS12: {testSuite}}}
	for _, lenient := range []bool{false, true} {
		p := startVulnServer(t, flaws{lenientUnknown: lenient})
		got := p.ALPACA(context.Background(), res)
		if got.StrictALPN == nil || *got.StrictALPN == lenient || got.StrictSNI == nil || *got.StrictSNI == lenient {
			t.Errorf("lenient %v: %+v", lenient, got)
		}
	}
}
