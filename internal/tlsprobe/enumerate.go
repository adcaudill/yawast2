package tlsprobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"
)

// Result is what enumeration found.
type Result struct {
	SSLv2        bool
	SSLv2Ciphers []string
	// Versions are the supported versions, oldest first.
	Versions []uint16
	// Suites per version, in the server's order when ServerOrder is set
	// for it, otherwise in the order offered.
	Suites      map[uint16][]uint16
	ServerOrder map[uint16]bool
	// Groups13 are the TLS 1.3 groups, in the server's preference order;
	// Groups12 the ECDHE curves of TLS 1.2 and earlier.
	Groups13       []uint16
	Groups12       []uint16
	ExplicitCurves bool
	DH             *DHInfo
	// ECDHReuse is set when ECDHE was checked: whether the server reused
	// its public point across handshakes.
	ECDHReuse *bool
	// MD5SigAlg and SHA1SigAlg are set when the server signed its TLS 1.2
	// key exchange with MD5 or SHA-1 after the client offered only those.
	MD5SigAlg, SHA1SigAlg uint16
	// WeakChosen is set when the server picked a weaker TLS 1.2 suite (CBC,
	// RC4, 3DES, or no forward secrecy) that the client listed before a
	// forward-secret AEAD suite: client order decides, and clients can be
	// steered to a weak suite.
	WeakChosen bool
	// Sentinel is set when checked (TLS 1.3 server, TLS 1.2 negotiated):
	// whether the downgrade sentinel was present.
	Sentinel *bool
	// Intolerance lists ClientHello features the server fails on.
	Intolerance []string
	// Unknown lists what could not be determined (network failures).
	Unknown []string
	// Partial is set by Versions: Suites holds one suite per version, not
	// all of them.
	Partial bool
}

// DHInfo describes the server's DHE parameters.
type DHInfo struct {
	Bits   int
	Known  *KnownPrime
	Reused bool // the same public value in two handshakes
	P      *big.Int
}

// Supports reports whether v is supported.
func (r *Result) Supports(v uint16) bool { return slices.Contains(r.Versions, v) }

// legacyVersions are probed with ClientHellos capped at that version.
var legacyVersions = []uint16{SSL30, TLS10, TLS11, TLS12}

const chunkSize = 128

func (p *Prober) refused(err error) bool {
	var a *Alert
	return errors.As(err, &a) || errors.Is(err, ErrNoHandshake)
}

// sigAlgs offered by default: modern schemes, then legacy ones, so servers
// that only have legacy keys can still answer.
var defaultSigAlgs = []uint16{0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808,
	0x0401, 0x0501, 0x0601, 0x0303, 0x0301, 0x0302, 0x0402, 0x0502, 0x0602, 0x0201, 0x0203, 0x0202}

// classicGroups are the groups offered for TLS 1.2 and earlier: elliptic
// curves (IANA 1-30) and the FFDHE groups.
func (p *Prober) classicGroups() []uint16 {
	var out []uint16
	for _, g := range p.reg.GroupList {
		if (g.ID >= 1 && g.ID <= 30) || (g.ID >= 256 && g.ID <= 260) {
			out = append(out, g.ID)
		}
	}
	return out
}

// allGroups is every registered group except the explicit-curve markers.
func (p *Prober) allGroups() []uint16 {
	var out []uint16
	for _, g := range p.reg.GroupList {
		if g.ID < 0xFF00 {
			out = append(out, g.ID)
		}
	}
	return out
}

// offer sends a ClientHello for version v (TLS 1.2 and earlier) and
// returns the response if the server negotiated v with an offered suite.
// netErr is set when the network, not the server, ended the probe.
func (p *Prober) offer(ctx context.Context, v uint16, suites, groups, sigAlgs []uint16) (*Response, bool, bool) {
	h := Hello{Version: v, Suites: suites, Groups: groups, SigAlgs: sigAlgs, NoExtensions: v == SSL30}
	resp, err := p.Hello(ctx, h)
	if err != nil {
		return nil, false, !p.refused(err)
	}
	ok := resp.Version == v && slices.Contains(suites, resp.Suite)
	return resp, ok, false
}

// offer13 sends a TLS 1.3 ClientHello; the server answers with a
// HelloRetryRequest naming its suite and group.
func (p *Prober) offer13(ctx context.Context, suites, groups []uint16, grease bool, padTo int, extraVersions ...uint16) (*Response, bool, bool) {
	versions := append(append([]uint16{}, extraVersions...), TLS13)
	h := Hello{Version: TLS12, Versions: versions, Suites: suites, Groups: groups, SigAlgs: defaultSigAlgs, Grease: grease, PadTo: padTo}
	resp, err := p.Hello(ctx, h)
	if err != nil {
		return nil, false, !p.refused(err)
	}
	return resp, resp.Version == TLS13 && slices.Contains(suites, resp.Suite), false
}

// pickAll repeatedly offers the remaining items and removes the one chosen,
// returning the choices in order.
func pickAll(items []uint16, pick func([]uint16) (uint16, bool, bool)) (chosen []uint16, netErr bool) {
	remaining := append([]uint16{}, items...)
	for len(remaining) > 0 {
		c, ok, ne := pick(remaining)
		if ne {
			return chosen, true
		}
		if !ok {
			break
		}
		chosen = append(chosen, c)
		remaining = slices.DeleteFunc(remaining, func(x uint16) bool { return x == c })
	}
	return chosen, false
}

// Scan enumerates the server.
func (p *Prober) Scan(ctx context.Context) (*Result, error) {
	res := &Result{Suites: map[uint16][]uint16{}, ServerOrder: map[uint16]bool{}}

	if ciphers, ok, err := p.SSLv2(ctx); err != nil {
		res.Unknown = append(res.Unknown, "SSL 2.0: "+err.Error())
	} else if ok {
		res.SSLv2 = true
		for _, c := range ciphers {
			name := SSLv2Ciphers[c]
			if name == "" {
				name = fmt.Sprintf("0x%06X", c)
			}
			res.SSLv2Ciphers = append(res.SSLv2Ciphers, name)
		}
	}

	var legacySuites, suites13 []uint16
	for _, s := range p.reg.Suites {
		if s.TLS13 {
			suites13 = append(suites13, s.ID)
		} else {
			legacySuites = append(legacySuites, s.ID)
		}
	}
	groups := p.classicGroups()

	for _, v := range legacyVersions {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		found, netErr := p.enumerateLegacy(ctx, v, legacySuites, groups)
		if netErr {
			res.Unknown = append(res.Unknown, VersionName(v)+": the connection failed")
		}
		if len(found) == 0 {
			continue
		}
		res.Versions = append(res.Versions, v)
		res.Suites[v], res.ServerOrder[v] = p.order(found, func(s []uint16) (uint16, bool, bool) {
			r, ok, ne := p.offer(ctx, v, s, groups, defaultSigAlgs)
			if !ok {
				return 0, false, ne
			}
			return r.Suite, true, false
		})
	}

	// TLS 1.3: suites, then groups (by HelloRetryRequest).
	all := p.allGroups()
	found13, netErr := pickAll(suites13, func(s []uint16) (uint16, bool, bool) {
		r, ok, ne := p.offer13(ctx, s, all, false, 0)
		if !ok {
			return 0, false, ne
		}
		return r.Suite, true, false
	})
	if netErr {
		res.Unknown = append(res.Unknown, "TLS 1.3: the connection failed")
	}
	if len(found13) > 0 {
		res.Versions = append(res.Versions, TLS13)
		res.Suites[TLS13], res.ServerOrder[TLS13] = p.order(found13, func(s []uint16) (uint16, bool, bool) {
			r, ok, ne := p.offer13(ctx, s, all, false, 0)
			if !ok {
				return 0, false, ne
			}
			return r.Suite, true, false
		})
		res.Groups13, _ = pickAll(all, func(g []uint16) (uint16, bool, bool) {
			r, ok, ne := p.offer13(ctx, found13, g, false, 0)
			if !ok || r.Group == 0 || !slices.Contains(g, r.Group) {
				return 0, false, ne
			}
			return r.Group, true, false
		})
	}

	p.keyExchange(ctx, res, groups)
	p.downgradeAndTolerance(ctx, res, found13)
	return res, ctx.Err()
}

// enumerateLegacy finds the suites supported at version v, offering them in
// chunks: some servers fail on very large ClientHellos.
func (p *Prober) enumerateLegacy(ctx context.Context, v uint16, suites, groups []uint16) ([]uint16, bool) {
	var found []uint16
	for start := 0; start < len(suites); start += chunkSize {
		chunk := suites[start:min(start+chunkSize, len(suites))]
		got, netErr := pickAll(chunk, func(s []uint16) (uint16, bool, bool) {
			r, ok, ne := p.offer(ctx, v, s, groups, defaultSigAlgs)
			if !ok {
				return 0, false, ne
			}
			return r.Suite, true, false
		})
		found = append(found, got...)
		if netErr {
			return found, true
		}
	}
	return found, false
}

// order determines whether the server enforces its own preference (it picks
// the same suite whichever order the client offers) and, if so, its order.
func (p *Prober) order(found []uint16, pick func([]uint16) (uint16, bool, bool)) ([]uint16, bool) {
	if len(found) < 2 {
		return found, false
	}
	first, ok1, _ := pick(found)
	reversed := slices.Clone(found)
	slices.Reverse(reversed)
	second, ok2, _ := pick(reversed)
	if !ok1 || !ok2 || first != second {
		return found, false
	}
	ordered, _ := pickAll(found, pick)
	if len(ordered) != len(found) {
		return found, true
	}
	return ordered, true
}

// best returns the newest supported version up to TLS 1.2 (or 0).
func (r *Result) best() uint16 {
	var v uint16
	for _, x := range r.Versions {
		if x <= TLS12 && x > v {
			v = x
		}
	}
	return v
}

func (p *Prober) suitesWhere(r *Result, v uint16, f func(Suite) bool) []uint16 {
	var out []uint16
	for _, id := range r.Suites[v] {
		if s, ok := p.reg.Suite(id); ok && f(s) {
			out = append(out, id)
		}
	}
	return out
}

// newestWith returns the newest version up to TLS 1.2 (excluding SSL 3.0)
// that has suites matching f, and those suites.
func (p *Prober) newestWith(res *Result, f func(Suite) bool) (uint16, []uint16) {
	for i := len(res.Versions) - 1; i >= 0; i-- {
		v := res.Versions[i]
		if v > TLS12 || v == SSL30 {
			continue
		}
		if suites := p.suitesWhere(res, v, f); len(suites) > 0 {
			return v, suites
		}
	}
	return 0, nil
}

// keyExchange examines ECDHE curves, DHE parameters, key reuse, and weak
// signature algorithms, each at the newest version (up to TLS 1.2) that
// offers suites of that kind.
func (p *Prober) keyExchange(ctx context.Context, res *Result, groups []uint16) {
	if v, ecdhe := p.newestWith(res, Suite.ECDHE); v != 0 {
		var curves []uint16
		for _, g := range groups {
			if g <= 30 {
				curves = append(curves, g)
			}
		}
		res.Groups12, _ = pickAll(curves, func(g []uint16) (uint16, bool, bool) {
			r, ok, ne := p.offer(ctx, v, ecdhe, g, defaultSigAlgs)
			if !ok || r.KeyExchange == nil || r.KeyExchange.Explicit || !slices.Contains(g, r.KeyExchange.Group) {
				return 0, false, ne
			}
			return r.KeyExchange.Group, true, false
		})
		if r, ok, _ := p.offer(ctx, v, ecdhe, []uint16{0xFF01, 0xFF02}, defaultSigAlgs); ok && r.KeyExchange != nil {
			res.ExplicitCurves = r.KeyExchange.Explicit
		}
		if len(res.Groups12) > 0 {
			a, ok1, _ := p.offer(ctx, v, ecdhe, res.Groups12[:1], defaultSigAlgs)
			b, ok2, _ := p.offer(ctx, v, ecdhe, res.Groups12[:1], defaultSigAlgs)
			if ok1 && ok2 && a.KeyExchange != nil && b.KeyExchange != nil {
				reused := bytes.Equal(a.KeyExchange.Point, b.KeyExchange.Point)
				res.ECDHReuse = &reused
			}
		}
	}
	if v, dhe := p.newestWith(res, Suite.DHE); v != 0 {
		a, ok1, _ := p.offer(ctx, v, dhe, groups, defaultSigAlgs)
		b, ok2, _ := p.offer(ctx, v, dhe, groups, defaultSigAlgs)
		if ok1 && a.KeyExchange != nil && a.KeyExchange.DH {
			info := &DHInfo{Bits: a.KeyExchange.P.BitLen(), P: a.KeyExchange.P}
			if k, ok := LookupPrime(a.KeyExchange.P); ok {
				info.Known = &k
			}
			if ok2 && b.KeyExchange != nil && b.KeyExchange.DH {
				info.Reused = a.KeyExchange.Y.Cmp(b.KeyExchange.Y) == 0
			}
			res.DH = info
		}
	}
	if !res.Supports(TLS12) {
		return
	}
	ephemeral := p.suitesWhere(res, TLS12, func(s Suite) bool { return s.DHE() || s.ECDHE() })
	if len(ephemeral) > 0 {
		// MD5 and SHA-1 separately: TLS 1.2 servers commonly still sign with
		// SHA-1 for clients that offer nothing else (RFC 5246's default).
		for _, offer := range []struct {
			algs []uint16
			dst  *uint16
		}{{[]uint16{0x0101, 0x0102, 0x0103}, &res.MD5SigAlg}, {[]uint16{0x0201, 0x0202, 0x0203}, &res.SHA1SigAlg}} {
			if r, ok, _ := p.offer(ctx, TLS12, ephemeral, groups, offer.algs); ok && r.KeyExchange != nil &&
				slices.Contains(offer.algs, r.KeyExchange.SigAlg) {
				*offer.dst = r.KeyExchange.SigAlg
			}
		}
	}
	strong := p.suitesWhere(res, TLS12, func(s Suite) bool { return s.AEAD && s.ForwardSecret() })
	weaker := p.suitesWhere(res, TLS12, func(s Suite) bool { return !s.AEAD || !s.ForwardSecret() })
	if len(strong) > 0 && len(weaker) > 0 {
		if r, ok, _ := p.offer(ctx, TLS12, append(append([]uint16{}, weaker...), strong...), groups, defaultSigAlgs); ok {
			res.WeakChosen = slices.Contains(weaker, r.Suite)
		}
	}
}

// intoleranceTries is how often a ClientHello with a feature must fail
// before the server is taken for intolerant of it: a refused handshake
// that's only intermittent (a network path that drops some large
// ClientHellos, as seen on badssl.com's hosts) isn't intolerance.
const intoleranceTries = 3

// downgradeAndTolerance checks the TLS 1.3 downgrade sentinel and whether
// the server tolerates GREASE, large ClientHellos, and unknown versions:
// only a feature that fails every time, while the plain ClientHello still
// works between tries, counts.
func (p *Prober) downgradeAndTolerance(ctx context.Context, res *Result, found13 []uint16) {
	if res.Supports(TLS13) && res.Supports(TLS12) {
		if r, ok, _ := p.offer(ctx, TLS12, res.Suites[TLS12], p.classicGroups(), defaultSigAlgs); ok && len(r.Random) == 32 {
			present := bytes.Equal(r.Random[24:], downgradeSentinel12)
			res.Sentinel = &present
		}
	}
	all := p.allGroups()
	switch {
	case res.Supports(TLS13):
		try := func(name string, grease bool, padTo int, extra ...uint16) {
			for range intoleranceTries {
				if _, ok, ne := p.offer13(ctx, found13, all, grease, padTo, extra...); ok || ne {
					return
				}
				// The plain ClientHello must still work, or nothing is shown.
				if _, ok, _ := p.offer13(ctx, found13, all, false, 0); !ok {
					return
				}
			}
			res.Intolerance = append(res.Intolerance, name)
		}
		try("GREASE values (RFC 8701)", true, 0)
		try("a ClientHello larger than 512 bytes", false, 1500)
		try("an unknown TLS version in supported_versions", false, 0, 0x0305)
	case res.best() >= TLS10:
		v := res.best()
		suites := res.Suites[v]
		base := Hello{Version: v, Suites: suites, Groups: p.classicGroups(), SigAlgs: defaultSigAlgs}
		check := func(name string, h Hello) {
			for range intoleranceTries {
				resp, err := p.Hello(ctx, h)
				failed := err != nil && p.refused(err) || err == nil && resp.Version != v
				if !failed {
					return
				}
				if r, err := p.Hello(ctx, base); err != nil || r.Version != v {
					return
				}
			}
			res.Intolerance = append(res.Intolerance, name)
		}
		g := base
		g.Grease = true
		check("GREASE values (RFC 8701)", g)
		l := base
		l.PadTo = 1500
		check("a ClientHello larger than 512 bytes", l)
		u := base
		u.Version = 0x0305 // a future version: the server must negotiate its own
		check("an unknown TLS version", u)
	}
}

// SuitesFor returns the newest version from TLS 1.0 to 1.2 with suites
// matching f, and those suites. For a Partial result, which does not list
// every suite, it returns every registered suite matching f for the newest
// such version, for the server to choose from.
func (p *Prober) SuitesFor(r *Result, f func(Suite) bool) (uint16, []uint16) {
	for i := len(r.Versions) - 1; i >= 0; i-- {
		v := r.Versions[i]
		if v < TLS10 || v > TLS12 {
			continue
		}
		if r.Partial {
			var all []uint16
			for _, s := range p.reg.Suites {
				if !s.TLS13 && f(s) {
					all = append(all, s.ID)
				}
			}
			return v, all
		}
		if suites := p.suitesWhere(r, v, f); len(suites) > 0 {
			return v, suites
		}
	}
	return 0, nil
}

// Completable reports whether the prober can complete a handshake with s
// at version v.
func Completable(s Suite, v uint16) bool {
	_, ok := completable(s, v)
	return ok
}
