package tlsprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

// Implementation vulnerability probes. Each detects a flaw from how the
// server reacts, without exploiting it: no server memory is read beyond
// what the flaw itself returns (Ticketbleed returns 31 bytes, which are
// discarded), and no secret is recovered.

// Reaction is how the server responded to a probe.
type Reaction struct {
	Alert   int  // the alert's description, or -1
	Record  byte // the first record's type, when it was not an alert
	Closed  bool // the connection was closed (after any record)
	Timeout bool // nothing arrived in time
}

func (r Reaction) String() string {
	var parts []string
	switch {
	case r.Alert >= 0:
		parts = append(parts, fmt.Sprintf("alert %d", r.Alert))
	case r.Record == recordAppData:
		parts = append(parts, "application data")
	case r.Record != 0:
		parts = append(parts, fmt.Sprintf("record type %d", r.Record))
	case r.Timeout:
		return "no response"
	}
	if r.Closed {
		parts = append(parts, "connection closed")
	} else if len(parts) > 0 {
		parts = append(parts, "connection open")
	}
	return strings.Join(parts, ", ")
}

// reactionWait is how long a probe waits for the server's reaction, and
// closeWait how long it then waits to see whether the server closes.
var reactionWait, closeWait = 3 * time.Second, time.Second

func closedErr(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		strings.Contains(err.Error(), "reset") || strings.Contains(err.Error(), "broken pipe")
}

// react reads the server's reaction: its first record, then whether it
// closes the connection.
func (s *sconn) react() Reaction {
	r := Reaction{Alert: -1}
	_ = s.conn.SetDeadline(time.Now().Add(reactionWait))
	typ, payload, err := s.readRecord()
	switch {
	case err == nil:
		if typ == recordAlert && len(payload) >= 2 {
			r.Alert = int(payload[1])
		} else {
			r.Record = typ
		}
	case errors.Is(err, os.ErrDeadlineExceeded):
		r.Timeout = true
		return r
	case errors.Is(err, errBadRecord):
		r.Record = 255 // undecryptable: reported as a record of unknown type
	default:
		r.Closed = closedErr(err)
		return r
	}
	_ = s.conn.SetDeadline(time.Now().Add(closeWait))
	for {
		if _, _, err := s.readRecord(); err != nil {
			r.Closed = !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, errBadRecord)
			return r
		}
	}
}

// drainWait is how long drain waits for data the server sends unprompted.
var drainWait = 500 * time.Millisecond

// drain reads and discards what the server sends without being asked, such
// as the greeting of protocols where the server speaks first.
func (s *sconn) drain() {
	_ = s.conn.SetDeadline(time.Now().Add(drainWait))
	defer func() { _ = s.conn.SetDeadline(time.Now().Add(reactionWait)) }() // the deadline covers writes too
	for {
		if _, _, err := s.readRecord(); err != nil {
			return
		}
	}
}

// probe12 opens a connection and reads the first flight of a TLS 1.0-1.2
// handshake, leaving the connection open for the probe.
//
// A server that closes without a word before its ServerHelloDone is tried
// SilentRetries more times, as Hello does: nothing has been sent yet that
// the server's reaction could reveal, so a dropped connection is retried.
func (p *Prober) probe12(ctx context.Context, h Hello) (*flight12, func(), error) {
	for i := 0; ; i++ {
		f, done, err := p.probe12Once(ctx, h)
		if err == nil || i >= p.SilentRetries || !silentClose(err) || ctx.Err() != nil {
			return f, done, err
		}
	}
}

// silentClose reports a connection that ended with no alert.
func silentClose(err error) bool {
	return errors.Is(err, ErrNoHandshake) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func (p *Prober) probe12Once(ctx context.Context, h Hello) (*flight12, func(), error) {
	if h.ServerName == "" {
		h.ServerName = p.ServerName
	}
	if h.Groups == nil {
		h.Groups = p.classicGroups()
	}
	if h.SigAlgs == nil {
		h.SigAlgs = defaultSigAlgs
	}
	s, stop, err := p.open(ctx)
	if err != nil {
		return nil, nil, err
	}
	done := func() { stop(); _ = s.conn.Close() }
	f, err := p.begin12(s, h)
	if err != nil {
		done()
		return nil, nil, err
	}
	return f, done, nil
}

// Heartbleed reports whether the server answers a heartbeat request whose
// claimed payload length overruns the request (CVE-2014-0160). The claimed
// length covers the probe's own payload and padding, so a vulnerable
// server echoes back only the probe's bytes, never its own memory; a
// patched server discards the request. applicable is false when the server
// does not negotiate the heartbeat extension.
func (p *Prober) Heartbleed(ctx context.Context, v uint16, suites []uint16) (applicable, vulnerable bool, err error) {
	f, done, err := p.probe12(ctx, Hello{Version: v, Suites: suites, Heartbeat: true})
	if err != nil {
		return false, false, err
	}
	defer done()
	if _, ok := f.hello.Extensions[extHeartbeat]; !ok {
		return false, false, nil
	}
	// payload_length claims the whole body: a correct server sees that 3 +
	// the body + 16 (minimum padding) exceeds the message and discards it;
	// a vulnerable one echoes the body, our own bytes. The body is 4 KiB so
	// that the response is too: during the handshake OpenSSL writes through
	// a 4 KiB buffer it flushes only at the handshake's own steps, and a
	// smaller response waits there for a flush that never comes (OpenSSL
	// 1.0.1f, test/labs/tls-vulns).
	body := make([]byte, heartbleedBody)
	_, _ = rand.Read(body)
	msg := append([]byte{1, byte(heartbleedBody >> 8), byte(heartbleedBody & 0xff)}, body...)
	if err := f.s.writeRecord(recordHeartbeat, msg); err != nil {
		return true, false, nil
	}
	_ = f.s.conn.SetDeadline(time.Now().Add(reactionWait))
	for {
		typ, payload, err := f.s.readRecord()
		if err != nil {
			return true, false, nil
		}
		if typ == recordHeartbeat {
			return true, len(payload) >= 3 && payload[0] == 2, nil // heartbeat_response
		}
		if typ == recordAlert {
			return true, false, nil
		}
	}
}

const recordHeartbeat = 24

// heartbleedBody is the Heartbleed probe's payload and padding, in bytes.
const heartbleedBody = 4096

// CCSInjection reports whether the server accepts a ChangeCipherSpec before
// the key exchange (CVE-2014-0224). After the server's first flight, the
// probe sends two ChangeCipherSpec messages: a patched server rejects the
// first (unexpected_message); a vulnerable one accepts it, switches to keys
// derived from an empty master secret, and fails to decrypt the second
// (bad_record_mac or decryption_failed).
func (p *Prober) CCSInjection(ctx context.Context, v uint16, suites []uint16) (bool, Reaction, error) {
	f, done, err := p.probe12(ctx, Hello{Version: v, Suites: suites})
	if err != nil {
		return false, Reaction{}, err
	}
	defer done()
	_ = f.s.writeRecord(recordCCS, []byte{1})
	_ = f.s.writeRecord(recordCCS, []byte{1})
	r := f.s.react()
	return r.Alert == 20 || r.Alert == 21, r, nil
}

// Ticketbleed reports whether the server, resuming a session from a ticket,
// echoes a 32-byte session ID when the client sent a 1-byte one
// (CVE-2016-9244, F5 BIG-IP): the other 31 bytes are its memory. They are
// discarded.
func (p *Prober) Ticketbleed(ctx context.Context, v, suite uint16, ticket []byte) (bool, error) {
	id := make([]byte, 1)
	_, _ = rand.Read(id)
	resp, err := p.Hello(ctx, Hello{Version: v, Suites: []uint16{suite}, Groups: p.classicGroups(), SigAlgs: defaultSigAlgs,
		Ticket: ticket, SessionID: id})
	if err != nil {
		if p.refused(err) {
			return false, nil
		}
		return false, err
	}
	return len(resp.SessionID) == 32 && resp.SessionID[0] == id[0], nil
}

// RobotResult is the outcome of the ROBOT probe.
type RobotResult struct {
	Vulnerable   bool
	Strong       bool // the oracle distinguishes the PKCS#1 header alone, so attacks are fast
	Inconclusive bool // the server's reactions changed between rounds
	Shortened    bool // found without sending ChangeCipherSpec and Finished
	Reactions    map[string]string
}

// robotPayloads are the premaster secret encodings ROBOT compares (after
// Böck, Somorovsky, and Young's robot-detect): one correctly formatted, the
// others wrong in one way each.
var robotPayloads = []string{"correct", "wrong first bytes", "0x00 in the wrong place", "no 0x00 separator", "wrong version"}

// ROBOT checks for a Bleichenbacher padding oracle in RSA key exchange
// (Return Of Bleichenbacher's Oracle Threat): it sends ClientKeyExchange
// messages whose premaster secrets are correctly or incorrectly PKCS#1
// formatted, and compares the server's reactions, which should not differ.
// Differences are confirmed with a second round. suites are RSA key
// exchange suites.
func (p *Prober) ROBOT(ctx context.Context, v uint16, suites []uint16) (*RobotResult, error) {
	res := &RobotResult{}
	for _, full := range []bool{true, false} {
		first, err := p.robotRound(ctx, v, suites, full)
		if err != nil {
			return nil, err
		}
		if allSame(first) {
			continue
		}
		second, err := p.robotRound(ctx, v, suites, full)
		if err != nil {
			return nil, err
		}
		res.Reactions = map[string]string{}
		for i, name := range robotPayloads {
			res.Reactions[name] = first[i].String()
		}
		if !slices.Equal(first, second) {
			res.Inconclusive = true
			return res, nil
		}
		res.Vulnerable, res.Shortened = true, !full
		res.Strong = first[1] != first[2] || first[1] != first[3]
		return res, nil
	}
	return res, nil
}

func allSame(rs []Reaction) bool {
	for _, r := range rs[1:] {
		if r != rs[0] {
			return false
		}
	}
	return true
}

// errNotRSA reports a server whose certificate has no RSA key.
var errNotRSA = errors.New("tlsprobe: the certificate's key is not RSA")

func (p *Prober) robotRound(ctx context.Context, v uint16, suites []uint16, full bool) ([]Reaction, error) {
	out := make([]Reaction, len(robotPayloads))
	// Wrong first bytes, then the correct format: if neither draws a
	// response before the timeout (common when the client stops after
	// ClientKeyExchange), the server is not telling formats apart, and the
	// rest of the round would only add timeouts.
	for n, i := range []int{1, 0, 2, 3, 4} {
		if n == 2 && out[0].Timeout && out[1].Timeout {
			for j := 2; j < len(out); j++ {
				out[j] = out[0]
			}
			break
		}
		f, done, err := p.probe12(ctx, Hello{Version: v, Suites: suites})
		if err != nil {
			return nil, err
		}
		pub, err := rsaKey(f.certs)
		if err != nil {
			done()
			return nil, err
		}
		k := (pub.N.BitLen() + 7) / 8
		m := new(big.Int).SetBytes(robotMessage(i, k, v))
		c := new(big.Int).Exp(m, big.NewInt(int64(pub.E)), pub.N).FillBytes(make([]byte, k))
		cke := append(binary.BigEndian.AppendUint16(nil, uint16(k)), c...) //nolint:gosec // modulus bytes
		_ = f.s.writeRecord(recordHandshake, handshakeMessage(msgClientKeyExchange, cke))
		if full {
			_ = f.s.writeRecord(recordCCS, []byte{1})
			finished := make([]byte, 48) // an "encrypted" Finished the server cannot verify
			_, _ = rand.Read(finished)
			_ = f.s.writeRecord(recordHandshake, finished)
		}
		out[i] = f.s.react()
		done()
	}
	return out, nil
}

func rsaKey(certs [][]byte) (*rsa.PublicKey, error) {
	if len(certs) == 0 {
		return nil, errNotRSA
	}
	cert, err := x509.ParseCertificate(certs[0])
	if err != nil {
		return nil, errNotRSA
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errNotRSA
	}
	return pub, nil
}

func nonZero(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		for b[i] == 0 {
			_, _ = rand.Read(b[i : i+1])
		}
	}
	return b
}

// robotMessage builds payload i (see robotPayloads) for a k-byte modulus.
func robotMessage(i, k int, v uint16) []byte {
	pad := nonZero(k - 51)
	secret := nonZero(46)
	version := binary.BigEndian.AppendUint16(nil, v)
	var m []byte
	switch i {
	case 0:
		m = slices.Concat([]byte{0, 2}, pad, []byte{0}, version, secret)
	case 1:
		m = slices.Concat([]byte{0x41, 0x17}, pad, []byte{0}, version, secret)
	case 2:
		m = slices.Concat([]byte{0, 2}, pad, []byte{0x11}, secret, []byte{0, 0x11})
	case 3:
		m = slices.Concat([]byte{0, 2}, pad, []byte{0x11}, []byte{0x11, 0x11}, secret)
	case 4:
		m = slices.Concat([]byte{0, 2}, pad, []byte{0}, []byte{0x02, 0x02}, secret)
	}
	return m
}

// PaddingResult is the outcome of the CBC padding probe.
type PaddingResult struct {
	Version, Suite uint16
	// POODLETLS: a record with a valid MAC and invalid padding bytes was
	// accepted (CVE-2014-8730).
	POODLETLS bool
	// Oracle: the server reacted differently to records that should all
	// fail the same way (bad_record_mac), which reveals padding validity:
	// GOLDENDOODLE, Zombie POODLE, Sleeping POODLE, CVE-2016-2107,
	// CVE-2019-1559, and similar.
	Oracle bool
	// Known names the published flaw the oracle's reactions match, when
	// they match one: only patterns checked against the real software.
	Known        string
	Inconclusive bool
	Reactions    map[string]string
}

// knownOracle names the flaw whose reactions an oracle shows, or "".
// CVE-2016-2107 (OpenSSL 1.0.1 to 1.0.1s and 1.0.2 to 1.0.2g, AES-NI): a
// record that is all padding draws record_overflow where every other bad
// record draws bad_record_mac (test/labs/tls-vulns, OpenSSL 1.0.2g).
func knownOracle(r []Reaction) string {
	if r[4].Alert == 22 && r[1].Alert == 20 && r[3].Alert == 20 {
		return "CVE-2016-2107 (OpenSSL's AES-NI CBC code)"
	}
	return ""
}

// paddingVectors are the records the padding probe sends, one per
// connection: a valid control, then malformed variants a correct server
// rejects identically.
var paddingVectors = []string{"valid", "bad MAC", "bad padding", "bad MAC and padding", "padding fills the record", "padding overflows the record"}

// PaddingOracle completes a handshake with a CBC suite (TLS 1.0 to 1.2),
// then sends one application data record per connection: valid, or with a
// bad MAC, bad padding bytes, or padding that leaves no room for a MAC
// (after Young's padcheck). The record's plaintext is the prober's AppData,
// so with an HTTP request a valid record draws a response. suites are the
// CBC suites to offer.
func (p *Prober) PaddingOracle(ctx context.Context, v uint16, suites []uint16) (*PaddingResult, error) {
	first, res, err := p.paddingRound(ctx, v, suites)
	if err != nil {
		return nil, err
	}
	control := first[0]
	if p.AppData != nil && control.Record != recordAppData {
		res.Inconclusive = true // the valid record drew no response: the probe cannot be trusted
		return res, nil
	}
	res.POODLETLS = first[2].Record == recordAppData
	invalid := []Reaction{first[1], first[3], first[4], first[5]}
	if !res.POODLETLS {
		invalid = append(invalid, first[2])
	}
	if allSame(invalid) {
		return res, nil
	}
	second, _, err := p.paddingRound(ctx, v, suites)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(first, second) {
		res.Inconclusive = true
		return res, nil
	}
	res.Oracle = true
	res.Known = knownOracle(first)
	return res, nil
}

func (p *Prober) paddingRound(ctx context.Context, v uint16, suites []uint16) ([]Reaction, *PaddingResult, error) {
	res := &PaddingResult{Reactions: map[string]string{}}
	data := p.AppData
	if data == nil {
		data = bytes.Repeat([]byte{'A'}, 32)
	}
	out := make([]Reaction, len(paddingVectors))
	for i, name := range paddingVectors {
		sess, err := p.Handshake12(ctx, Hello{Version: v, Suites: suites})
		if err != nil {
			return nil, nil, err
		}
		res.Version, res.Suite = sess.Version, sess.Suite
		sess.s.drain() // a greeting (IMAPS, SMTPS) is not a reaction to the record
		c := sess.s.out
		_, payload := c.craft(recordAppData, data, func(mac []byte, bs int) []byte {
			return paddingVector(i, data, mac, bs)
		})
		_, err = sess.s.conn.Write(wrapRecord(recordAppData, sess.s.version, payload))
		if err == nil {
			out[i] = sess.s.react()
		} else {
			out[i] = Reaction{Alert: -1, Closed: true}
		}
		res.Reactions[name] = out[i].String()
		sess.Close()
	}
	return out, res, nil
}

// paddingVector builds vector i's plaintext (block-aligned): data, MAC,
// and padding, valid or not.
func paddingVector(i int, data, mac []byte, bs int) []byte {
	badMAC := append([]byte{}, mac...)
	badMAC[0] ^= 0x01
	padLen := bs - 1 - (len(data)+len(mac))%bs
	if padLen == 0 {
		padLen = bs // room for invalid padding bytes
	}
	pad := bytes.Repeat([]byte{byte(padLen)}, padLen+1) //nolint:gosec // padLen <= block size
	badPad := append([]byte{}, pad...)
	badPad[0] ^= 0x80
	switch i {
	case 0:
		return slices.Concat(data, mac, pad)
	case 1:
		return slices.Concat(data, badMAC, pad)
	case 2:
		return slices.Concat(data, mac, badPad)
	case 3:
		return slices.Concat(data, badMAC, badPad)
	case 4: // two blocks of padding: no data and no MAC
		return bytes.Repeat([]byte{byte(2*bs - 1)}, 2*bs) //nolint:gosec // 31
	default: // a padding length beyond the record
		return bytes.Repeat([]byte{0xFF}, 2*bs)
	}
}

// ALPACAResult says whether the server rejects ClientHellos for other
// application protocols (ALPN) or other names (SNI), which is what
// protects it from cross-protocol attacks between services sharing a
// certificate. A nil field was not determined.
type ALPACAResult struct {
	StrictALPN, StrictSNI *bool
}

// unknownProtocol and unknownName are offered by the ALPACA probe.
const (
	unknownProtocol = "yawast-unknown/1"
	unknownName     = "yawast-alpaca-probe.invalid"
)

// ALPACA offers an unknown ALPN protocol and an unknown server name, with
// the newest version before TLS 1.3 (or TLS 1.3 when it has nothing older).
func (p *Prober) ALPACA(ctx context.Context, res *Result) *ALPACAResult {
	out := &ALPACAResult{}
	var legacy uint16
	for _, v := range res.Versions {
		if v >= TLS10 && v <= TLS12 {
			legacy = v
		}
	}
	try := func(mod func(*Hello)) *bool {
		if legacy != 0 {
			h := Hello{Version: legacy, Suites: res.Suites[legacy], Groups: p.classicGroups(), SigAlgs: defaultSigAlgs}
			mod(&h)
			_, err := p.Hello(ctx, h)
			switch {
			case err == nil:
				return ptr(false)
			case p.refused(err):
				return ptr(true)
			}
			return nil
		}
		if !res.Supports(TLS13) {
			return nil
		}
		var h Hello
		mod(&h)
		sess, err := p.Handshake13(ctx, h, nil)
		switch {
		case err == nil:
			sess.Close()
			return ptr(false)
		case p.refused(err):
			return ptr(true)
		}
		return nil
	}
	out.StrictALPN = try(func(h *Hello) { h.ALPN = []string{unknownProtocol} })
	out.StrictSNI = try(func(h *Hello) { h.ServerName = unknownName })
	return out
}
