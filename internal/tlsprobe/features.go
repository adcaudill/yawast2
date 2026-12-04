package tlsprobe

import (
	"context"
	"errors"
	"slices"
)

// Features describes protocol features. A nil pointer means not checked
// (not applicable, or the probe failed; see Unknown).
type Features struct {
	// Legacy is the version the TLS 1.2-and-earlier features were tested
	// with: the newest supported, from TLS 1.0 to 1.2. 0 if none.
	Legacy uint16

	Compression         *bool // DEFLATE compression accepted (CRIME)
	SecureRenegotiation *bool // renegotiation_info returned (RFC 5746)
	ClientRenegotiation *bool // client-initiated renegotiation accepted
	EMS                 *bool // extended master secret (RFC 7627)
	Heartbeat           *bool // heartbeat extension returned
	NPN                 *bool // next protocol negotiation returned
	NPNProtocols        []string
	// FallbackSCSV is whether the server refused a fallback ClientHello
	// (RFC 7507); checked when it supports two or more versions.
	FallbackSCSV *bool

	// ALPN lists the protocols accepted, of those offered one at a time;
	// ALPNChecked is set when the check ran.
	ALPN        []string
	ALPNChecked bool

	// Resumption with TLS 1.2 and earlier.
	SessionIDResumption *bool
	TicketIssued        *bool
	TicketResumption    *bool
	TicketLifetime      uint32

	// TLS 1.3.
	Tickets13        *bool // NewSessionTicket sent
	Ticket13Lifetime uint32
	Resumption13     *bool
	MaxEarlyData     uint32
	EarlyData        *bool  // early data accepted on resumption
	PKCS1SigAlg13    uint16 // an RSA PKCS#1 v1.5 CertificateVerify, if the server sent one when offered only those

	Unknown []string
}

func ptr(b bool) *bool { return &b }

// alpnCandidates are offered one at a time.
var alpnCandidates = []string{"h2", "http/1.1", "http/1.0"}

// pkcs1SigAlgs are the RSA PKCS#1 v1.5 signature schemes TLS 1.3 forbids in
// CertificateVerify.
var pkcs1SigAlgs = []uint16{0x0401, 0x0501, 0x0601}

// Versions finds the supported versions from TLS 1.0 to 1.3 and, for each
// before TLS 1.3, one accepted suite: enough for Features when Scan did not
// run.
func (p *Prober) Versions(ctx context.Context) *Result {
	res := &Result{Suites: map[uint16][]uint16{}, ServerOrder: map[uint16]bool{}, Partial: true}
	var legacy, modern []uint16
	for _, s := range p.reg.Suites {
		if s.TLS13 {
			modern = append(modern, s.ID)
		} else {
			legacy = append(legacy, s.ID)
		}
	}
	for _, v := range []uint16{TLS10, TLS11, TLS12} {
		for start := 0; start < len(legacy); start += chunkSize {
			chunk := legacy[start:min(start+chunkSize, len(legacy))]
			if r, ok, _ := p.offer(ctx, v, chunk, p.classicGroups(), defaultSigAlgs); ok {
				res.Versions = append(res.Versions, v)
				res.Suites[v] = []uint16{r.Suite}
				break
			}
		}
	}
	if r, ok, _ := p.offer13(ctx, modern, p.allGroups(), false, 0); ok {
		res.Versions = append(res.Versions, TLS13)
		res.Suites[TLS13] = []uint16{r.Suite}
	}
	return res
}

// Features checks protocol features, using res (from Scan or Versions) for
// the supported versions and suites.
func (p *Prober) Features(ctx context.Context, res *Result) *Features {
	f := &Features{}
	unknown := func(what string, err error) {
		f.Unknown = append(f.Unknown, what+": "+err.Error())
	}
	var legacy uint16
	for _, v := range res.Versions {
		if v >= TLS10 && v <= TLS12 {
			legacy = v
		}
	}
	f.Legacy = legacy
	if legacy != 0 {
		p.legacyExtensions(ctx, res, f, unknown)
		p.legacySession(ctx, f, unknown)
	}
	p.fallback(ctx, res, f)
	if res.Supports(TLS13) {
		p.tls13(ctx, f, unknown)
	}
	p.alpn(ctx, res, f)
	return f
}

func (p *Prober) legacyHello(res *Result, v uint16) Hello {
	return Hello{Version: v, Suites: res.Suites[v], Groups: p.classicGroups(), SigAlgs: defaultSigAlgs}
}

// legacyExtensions offers compression and the extensions in one
// ClientHello, falling back to one at a time if the server refuses it.
func (p *Prober) legacyExtensions(ctx context.Context, res *Result, f *Features, unknown func(string, error)) {
	all := p.legacyHello(res, f.Legacy)
	all.Compression, all.EMS, all.Heartbeat, all.NPN = []byte{1, 0}, true, true, true
	resp, err := p.Hello(ctx, all)
	if err == nil {
		p.readExtensions(resp, f, nil)
		return
	}
	for name, set := range map[string]func(*Hello){
		"compression": func(h *Hello) { h.Compression = []byte{1, 0} },
		"ems":         func(h *Hello) { h.EMS = true },
		"heartbeat":   func(h *Hello) { h.Heartbeat = true },
		"npn":         func(h *Hello) { h.NPN = true },
	} {
		h := p.legacyHello(res, f.Legacy)
		set(&h)
		resp, err := p.Hello(ctx, h)
		if err != nil {
			if !p.refused(err) {
				unknown(name, err)
			}
			continue
		}
		p.readExtensions(resp, f, &name)
	}
}

// readExtensions records what a ServerHello says about the features
// offered: all of them, or only the one named.
func (p *Prober) readExtensions(resp *Response, f *Features, only *string) {
	is := func(name string) bool { return only == nil || *only == name }
	if is("compression") {
		f.Compression = ptr(resp.Compression == 1)
	}
	if is("ems") {
		_, ok := resp.Extensions[extEMS]
		f.EMS = ptr(ok)
	}
	if is("heartbeat") {
		_, ok := resp.Extensions[extHeartbeat]
		f.Heartbeat = ptr(ok)
	}
	if is("npn") {
		data, ok := resp.Extensions[extNPN]
		f.NPN = ptr(ok)
		r := &reader{b: data}
		for len(r.b) > 0 && !r.bad {
			if proto := r.vec8(); !r.bad {
				f.NPNProtocols = append(f.NPNProtocols, string(proto))
			}
		}
	}
	_, ok := resp.Extensions[extRenegotiationInfo]
	f.SecureRenegotiation = ptr(ok)
}

// legacySession completes a handshake, then tests client-initiated
// renegotiation and resumption by session ID and ticket.
func (p *Prober) legacySession(ctx context.Context, f *Features, unknown func(string, error)) {
	sess, err := p.Handshake12(ctx, Hello{Version: f.Legacy, EMS: true, SessionTicket: true})
	if err != nil {
		what := "renegotiation and resumption (" + VersionName(f.Legacy) + ")"
		if errors.Is(err, errIncomplete) || p.refused(err) {
			err = errors.New("no handshake with a suite the prober can complete (AES with RSA, DHE, or ECDHE)")
		}
		unknown(what, err)
		return
	}
	ok, err := sess.Renegotiate()
	sess.Close()
	if err == nil {
		f.ClientRenegotiation = ptr(ok)
	}
	f.TicketIssued = ptr(sess.Ticket != nil)
	f.TicketLifetime = sess.TicketLifetime
	if ok, err := p.Resumes(ctx, sess, false); err == nil && len(sess.Hello.SessionID) > 0 {
		f.SessionIDResumption = ptr(ok)
	} else if len(sess.Hello.SessionID) == 0 {
		f.SessionIDResumption = ptr(false)
	}
	if sess.Ticket != nil {
		if ok, err := p.Resumes(ctx, sess, true); err == nil {
			f.TicketResumption = ptr(ok)
		}
	}
}

// fallback offers the second-newest version with TLS_FALLBACK_SCSV; a
// server honoring RFC 7507 refuses it (inappropriate_fallback).
func (p *Prober) fallback(ctx context.Context, res *Result, f *Features) {
	var versions []uint16
	for _, v := range res.Versions {
		if v >= TLS10 {
			versions = append(versions, v)
		}
	}
	if len(versions) < 2 {
		return
	}
	lower := versions[len(versions)-2]
	h := p.legacyHello(res, lower)
	h.Suites = append(slices.Clone(h.Suites), FallbackSCSV)
	resp, err := p.Hello(ctx, h)
	switch {
	case err == nil:
		f.FallbackSCSV = ptr(resp.Version != lower)
	case p.refused(err):
		f.FallbackSCSV = ptr(true)
	}
}

func (p *Prober) tls13(ctx context.Context, f *Features, unknown func(string, error)) {
	sess, err := p.Handshake13(ctx, Hello{}, nil)
	if err != nil {
		if errors.Is(err, errIncomplete) || p.refused(err) {
			err = errors.New("no handshake with AES-GCM and x25519 or secp256r1")
		}
		unknown("TLS 1.3 tickets and early data", err)
	} else {
		sess.ReadTickets()
		sess.Close()
		f.Tickets13 = ptr(len(sess.Tickets) > 0)
		if len(sess.Tickets) > 0 {
			t := sess.Tickets[0]
			f.Ticket13Lifetime, f.MaxEarlyData = t.Lifetime, t.MaxEarlyData
			// Early data is offered only when the ticket allows it, as RFC
			// 8446 requires of clients.
			r, err := p.Handshake13(ctx, Hello{EarlyData: t.MaxEarlyData > 0}, &t)
			if err == nil {
				r.Close()
				f.Resumption13 = ptr(r.Resumed)
				if t.MaxEarlyData > 0 {
					f.EarlyData = ptr(r.EarlyData)
				}
			} else if p.refused(err) {
				f.Resumption13 = ptr(false)
			}
		}
	}
	if r, err := p.Handshake13(ctx, Hello{SigAlgs: pkcs1SigAlgs}, nil); err == nil {
		r.Close()
		if slices.Contains(pkcs1SigAlgs, r.SigAlg) {
			f.PKCS1SigAlg13 = r.SigAlg
		}
	}
}

// alpn offers each candidate protocol alone, with the first flight of the
// newest version before TLS 1.3, or a TLS 1.3 handshake (which encrypts the
// answer) when the server has nothing older.
func (p *Prober) alpn(ctx context.Context, res *Result, f *Features) {
	for _, proto := range alpnCandidates {
		var data []byte
		switch {
		case f.Legacy != 0:
			h := p.legacyHello(res, f.Legacy)
			h.ALPN = []string{proto}
			resp, err := p.Hello(ctx, h)
			if err != nil {
				continue
			}
			data = resp.Extensions[extALPN]
		case res.Supports(TLS13):
			sess, err := p.Handshake13(ctx, Hello{ALPN: []string{proto}}, nil)
			if err != nil {
				continue
			}
			sess.Close()
			data = sess.Encrypted[extALPN]
		default:
			return
		}
		f.ALPNChecked = true
		r := &reader{b: data}
		list := &reader{b: r.vec16()}
		if got := string(list.vec8()); !list.bad && got == proto {
			f.ALPN = append(f.ALPN, proto)
		}
	}
}
