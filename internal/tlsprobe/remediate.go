package tlsprobe

import (
	"maps"
	"slices"
)

// Remediation is a hardened configuration for a server, built from what
// it has in steps, with what each step costs and gains for the simulated
// clients.
type Remediation struct {
	Steps []RemediationStep
	// Final is the configuration after every step.
	Final *Result
}

// RemediationStep is one change, simulated.
type RemediationStep struct {
	ID     string // protocols-legacy, protocols-deprecated, suites, groups, tls13
	Change string
	// Lost are the clients that connect before the step and can't after;
	// Improved those that negotiate a newer version, or a stronger suite,
	// after it.
	Lost, Improved []string
	// Added is set when the step adds what the server doesn't have (suites
	// for TLS 1.2, TLS 1.3): it needs the software to support them.
	Added bool
}

// recommended12 are the TLS 1.2 suites a server with none of its own
// forward-secret AEAD suites is told to add (Mozilla's intermediate
// profile's ECDHE suites), for an ECDSA or an RSA certificate.
var recommended12 = map[bool][]uint16{
	true:  {0xC02B, 0xC02C, 0xCCA9}, // ECDHE-ECDSA AES-128-GCM, AES-256-GCM, ChaCha20
	false: {0xC02F, 0xC030, 0xCCA8}, // ECDHE-RSA AES-128-GCM, AES-256-GCM, ChaCha20
}

// recommendedGroups are the curves a server with no ECDHE is told to add:
// X25519, P-256, P-384.
var recommendedGroups = []uint16{29, 23, 24}

// Remediate builds the hardened configuration for res: SSL 2.0 and 3.0
// off, then TLS 1.0 and 1.1, then only forward-secret AEAD suites in TLS
// 1.2 (adding standard ones when the server has none), then curves of at
// least 224 bits (Group.Weak), then TLS 1.3. Each step that changes something is
// simulated against clients: who loses access, who gains. ecdsa says the
// certificate's key, for the suites to add.
func Remediate(res *Result, reg *Registry, clients []ClientProfile, ecdsa bool) *Remediation {
	cur := cloneResult(res)
	out := &Remediation{}
	step := func(id, change string, added bool, apply func(r *Result)) {
		next := cloneResult(cur)
		apply(next)
		if sameConfig(cur, next) {
			return
		}
		s := RemediationStep{ID: id, Change: change, Added: added}
		for _, c := range clients {
			before, after := Simulate(cur, reg, c), Simulate(next, reg, c)
			switch {
			case before.OK && !after.OK:
				s.Lost = append(s.Lost, c.Name)
			case after.OK && (!before.OK || after.Version > before.Version || better(reg, after.Suite, before.Suite)):
				s.Improved = append(s.Improved, c.Name)
			}
		}
		out.Steps = append(out.Steps, s)
		cur = next
	}
	step("protocols-legacy", "Disable SSL 2.0 and SSL 3.0", false, func(r *Result) {
		r.SSLv2 = false
		r.Versions = slices.DeleteFunc(r.Versions, func(v uint16) bool { return v <= SSL30 })
		delete(r.Suites, SSL30)
	})
	if !cur.Supports(TLS12) && !cur.Supports(TLS13) {
		// Nothing newer to keep: TLS 1.2 comes in with standard suites.
		step("protocols-deprecated", "Enable TLS 1.2 (with ECDHE and AES-GCM or ChaCha20 suites), and disable TLS 1.0 and TLS 1.1",
			true, func(r *Result) {
				r.Versions = append(slices.DeleteFunc(r.Versions, func(v uint16) bool { return v == TLS10 || v == TLS11 }), TLS12)
				delete(r.Suites, TLS10)
				delete(r.Suites, TLS11)
				r.Suites[TLS12] = slices.Clone(recommended12[ecdsa])
				if len(r.Groups12) == 0 {
					r.Groups12 = slices.Clone(recommendedGroups)
				}
			})
	} else {
		step("protocols-deprecated", "Disable TLS 1.0 and TLS 1.1", false, func(r *Result) {
			r.Versions = slices.DeleteFunc(r.Versions, func(v uint16) bool { return v == TLS10 || v == TLS11 })
			delete(r.Suites, TLS10)
			delete(r.Suites, TLS11)
		})
	}
	strong := func(id uint16) bool {
		s, ok := reg.Suite(id)
		return ok && s.AEAD && s.ForwardSecret() && !s.CCM8 && !s.Export && !s.NullCipher && !s.Anonymous
	}
	kept := slices.DeleteFunc(slices.Clone(cur.Suites[TLS12]), func(id uint16) bool { return !strong(id) })
	if cur.Supports(TLS12) {
		if len(kept) > 0 {
			step("suites", "Offer only forward-secret AEAD cipher suites in TLS 1.2", false, func(r *Result) {
				r.Suites[TLS12] = kept
			})
		} else {
			step("suites", "Add forward-secret AEAD cipher suites (ECDHE with AES-GCM or ChaCha20) to TLS 1.2, and offer only those", true,
				func(r *Result) {
					r.Suites[TLS12] = slices.Clone(recommended12[ecdsa])
					if len(r.Groups12) == 0 {
						r.Groups12 = slices.Clone(recommendedGroups)
					}
				})
		}
	}
	step("groups", "Offer only strong groups (no binary curves, nor prime curves of 224 bits or fewer)", false, func(r *Result) {
		r.Groups12 = slices.DeleteFunc(r.Groups12, func(g uint16) bool { return reg.Group(g).Weak() })
		r.Groups13 = slices.DeleteFunc(r.Groups13, func(g uint16) bool { return reg.Group(g).Weak() })
	})
	step("tls13", "Enable TLS 1.3", true, func(r *Result) {
		if r.Supports(TLS13) {
			return
		}
		r.Versions = append(r.Versions, TLS13)
		r.Suites[TLS13] = []uint16{0x1301, 0x1302, 0x1303}
		r.Groups13 = slices.Clone(recommendedGroups)
	})
	out.Final = cur
	return out
}

// better reports whether suite a is stronger than b: forward secrecy, then
// AEAD.
func better(reg *Registry, a, b uint16) bool {
	sa, ok1 := reg.Suite(a)
	sb, ok2 := reg.Suite(b)
	if !ok1 || !ok2 {
		return false
	}
	rank := func(s Suite) int {
		r := 0
		if s.ForwardSecret() {
			r += 2
		}
		if s.AEAD {
			r++
		}
		return r
	}
	return rank(sa) > rank(sb)
}

func cloneResult(r *Result) *Result {
	c := *r
	c.Versions = slices.Clone(r.Versions)
	c.Suites = map[uint16][]uint16{}
	for v, s := range r.Suites {
		c.Suites[v] = slices.Clone(s)
	}
	c.ServerOrder = maps.Clone(r.ServerOrder)
	if c.ServerOrder == nil {
		c.ServerOrder = map[uint16]bool{}
	}
	c.Groups12 = slices.Clone(r.Groups12)
	c.Groups13 = slices.Clone(r.Groups13)
	return &c
}

func sameConfig(a, b *Result) bool {
	if a.SSLv2 != b.SSLv2 || !slices.Equal(a.Versions, b.Versions) || !slices.Equal(a.Groups12, b.Groups12) ||
		!slices.Equal(a.Groups13, b.Groups13) || len(a.Suites) != len(b.Suites) {
		return false
	}
	for v, s := range a.Suites {
		if !slices.Equal(s, b.Suites[v]) {
			return false
		}
	}
	return true
}
