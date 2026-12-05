package mailx

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/dnsx"
)

// SPF limits (RFC 7208 section 4.6.4).
const (
	spfMaxLookups = 10
	spfMaxVoids   = 2
	spfMaxDepth   = 10 // include/redirect nesting, beyond which a loop is assumed
)

// SPFProblem kinds, each a reason the policy fails or is weak.
const (
	SPFMultiple     = "multiple"      // more than one record: permerror
	SPFSyntax       = "syntax"        // an invalid term: permerror
	SPFTooMany      = "too-many"      // over 10 DNS-querying terms: permerror
	SPFVoids        = "voids"         // over 2 lookups with no answer: permerror
	SPFIncludeNone  = "include-none"  // an include or redirect target without a record: permerror
	SPFLoop         = "loop"          // include or redirect loop: permerror
	SPFPassAll      = "pass-all"      // +all (here or in an include): anyone passes
	SPFNeutralAll   = "neutral-all"   // ?all, or no all and no redirect: no protection
	SPFSoftFail     = "softfail-all"  // ~all
	SPFPtr          = "ptr"           // the ptr mechanism (deprecated)
	SPFLookupFailed = "lookup-failed" // a DNS query failed (temperror)
)

// SPFProblem is something wrong with an SPF policy.
type SPFProblem struct {
	Kind   string
	Detail string
}

// SPF is a domain's evaluated SPF policy.
type SPF struct {
	Domain   string
	Record   string   // the domain's own record; "" if none
	Found    bool     // a record was published
	Lookups  int      // DNS-querying terms counted, across includes
	Voids    int      // of those, lookups with no answer
	All      string   // the effective final qualifier: "+", "-", "~", "?", or "" (none: neutral)
	Includes []string // every include and redirect target, in order of evaluation
	Problems []SPFProblem
	// Authorizes reports whether the policy authorizes any sender: any
	// mechanism other than all (a domain that sends mail).
	Authorizes bool
}

// PermError reports whether the policy fails outright (receivers treat it
// as if there were no SPF, or as a failure).
func (s *SPF) PermError() bool {
	for _, p := range s.Problems {
		switch p.Kind {
		case SPFMultiple, SPFSyntax, SPFTooMany, SPFVoids, SPFIncludeNone, SPFLoop:
			return true
		}
	}
	return false
}

func (s *SPF) problem(kind, detail string) {
	for _, p := range s.Problems {
		if p.Kind == kind && p.Detail == detail {
			return
		}
	}
	s.Problems = append(s.Problems, SPFProblem{Kind: kind, Detail: detail})
}

// spfRecords returns the SPF records among TXT records.
func spfRecords(txts []string) []string {
	var out []string
	for _, t := range txts {
		lt := strings.ToLower(strings.TrimSpace(t))
		if lt == "v=spf1" || strings.HasPrefix(lt, "v=spf1 ") {
			out = append(out, strings.TrimSpace(t))
		}
	}
	return out
}

// EvaluateSPF fetches and evaluates domain's SPF policy, following includes
// and redirects to count DNS lookups, as receivers do.
func EvaluateSPF(ctx context.Context, c *dnsx.Client, domain string) (*SPF, error) {
	s := &SPF{Domain: domain}
	txts, _, err := TXT(ctx, c, domain)
	if err != nil {
		return nil, err
	}
	recs := spfRecords(txts)
	if len(recs) == 0 {
		return s, nil
	}
	s.Found, s.Record = true, recs[0]
	if len(recs) > 1 {
		s.problem(SPFMultiple, fmt.Sprintf("%d records", len(recs)))
	}
	e := &spfEval{c: c, s: s, seen: map[string]bool{strings.ToLower(domain): true}}
	all, redirected := e.record(ctx, domain, recs[0], 0)
	s.All = all
	switch {
	case s.All == "+":
		s.problem(SPFPassAll, domain)
	case s.All == "?" || (s.All == "" && !redirected):
		s.problem(SPFNeutralAll, "")
	case s.All == "~":
		s.problem(SPFSoftFail, "")
	}
	if s.Lookups > spfMaxLookups {
		s.problem(SPFTooMany, fmt.Sprintf("%d lookups", s.Lookups))
	}
	if s.Voids > spfMaxVoids {
		s.problem(SPFVoids, fmt.Sprintf("%d void lookups", s.Voids))
	}
	return s, nil
}

type spfEval struct {
	c    *dnsx.Client
	s    *SPF
	seen map[string]bool
}

// lookup counts a DNS-querying term, and a void lookup if it finds nothing.
func (e *spfEval) lookup(ctx context.Context, name string, qtypes ...uint16) {
	e.s.Lookups++
	if strings.Contains(name, "%") {
		return // a macro: depends on the message; not resolvable here
	}
	found := false
	for _, qt := range qtypes {
		resp, err := e.c.Query(ctx, name, qt)
		if err != nil {
			e.s.problem(SPFLookupFailed, name)
			return
		}
		for _, rr := range resp.Answer {
			if rr.Header().Rrtype == qt {
				found = true
			}
		}
	}
	if !found {
		e.s.Voids++
	}
}

// record evaluates one record. It returns its all qualifier and whether it
// ends in a redirect.
func (e *spfEval) record(ctx context.Context, domain, rec string, depth int) (all string, redirected bool) {
	if depth > spfMaxDepth {
		e.s.problem(SPFLoop, domain)
		return "", false
	}
	var redirect string
	terms := strings.Fields(rec)[1:]
	for _, term := range terms {
		lt := strings.ToLower(term)
		if name, value, ok := strings.Cut(lt, "="); ok && !strings.ContainsAny(name, ":/") {
			switch name {
			case "redirect":
				redirect = value
			case "exp":
			default:
				if !validModifierName(name) {
					e.s.problem(SPFSyntax, term)
				}
			}
			continue
		}
		q := "+"
		if strings.ContainsRune("+-~?", rune(lt[0])) {
			q, lt = lt[:1], lt[1:]
		}
		mech, arg, _ := strings.Cut(lt, ":")
		if i := strings.IndexByte(mech, '/'); i >= 0 {
			mech = mech[:i] // a/24, mx/24
		}
		target := domain
		if arg != "" {
			target = arg
			if i := strings.IndexByte(target, '/'); i >= 0 {
				target = target[:i]
			}
		}
		switch mech {
		case "all":
			all = q
		case "include":
			if arg == "" {
				e.s.problem(SPFSyntax, term)
				continue
			}
			e.s.Authorizes = true
			e.include(ctx, target, depth, q)
		case "a":
			e.s.Authorizes = true
			e.lookup(ctx, target, dns.TypeA, dns.TypeAAAA)
		case "mx":
			e.s.Authorizes = true
			e.lookup(ctx, target, dns.TypeMX)
		case "ptr":
			e.s.Authorizes = true
			e.s.Lookups++
			e.s.problem(SPFPtr, term)
		case "exists":
			if arg == "" {
				e.s.problem(SPFSyntax, term)
				continue
			}
			e.s.Authorizes = true
			e.lookup(ctx, target, dns.TypeA)
		case "ip4", "ip6":
			e.s.Authorizes = true
			if !validIP(mech, arg) {
				e.s.problem(SPFSyntax, term)
			}
		default:
			e.s.problem(SPFSyntax, term)
		}
	}
	// redirect applies only when there is no all mechanism.
	if redirect != "" && all == "" {
		e.s.Lookups++
		e.s.Includes = append(e.s.Includes, redirect)
		rec, ok := e.fetch(ctx, redirect)
		if !ok {
			return "", true
		}
		if e.seen[redirect] {
			e.s.problem(SPFLoop, redirect)
			return "", true
		}
		e.seen[redirect] = true
		a, _ := e.record(ctx, redirect, rec, depth+1)
		return a, true
	}
	return all, false
}

// include evaluates an included policy. An included record that passes
// everyone (+all) makes the including policy pass everyone too.
func (e *spfEval) include(ctx context.Context, target string, depth int, q string) {
	e.s.Lookups++
	e.s.Includes = append(e.s.Includes, target)
	if strings.Contains(target, "%") {
		return
	}
	if e.seen[target] {
		e.s.problem(SPFLoop, target)
		return
	}
	rec, ok := e.fetch(ctx, target)
	if !ok {
		return
	}
	e.seen[target] = true
	defer delete(e.seen, target) // the same include may appear twice, legitimately
	all, _ := e.record(ctx, target, rec, depth+1)
	if all == "+" && q == "+" {
		e.s.problem(SPFPassAll, target)
	}
}

// fetch returns an include or redirect target's record, recording the
// problem when there is none.
func (e *spfEval) fetch(ctx context.Context, name string) (string, bool) {
	txts, exists, err := TXT(ctx, e.c, name)
	if err != nil {
		e.s.problem(SPFLookupFailed, name)
		return "", false
	}
	recs := spfRecords(txts)
	if len(recs) == 0 {
		if !exists {
			e.s.Voids++
		}
		e.s.problem(SPFIncludeNone, name)
		return "", false
	}
	if len(recs) > 1 {
		e.s.problem(SPFMultiple, name)
	}
	return recs[0], true
}

func validModifierName(name string) bool {
	if name == "" || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	return strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-_.") == ""
}

func validIP(mech, arg string) bool {
	addr, cidr, hasCIDR := strings.Cut(arg, "/")
	ip := net.ParseIP(addr)
	if ip == nil || (mech == "ip4") != (ip.To4() != nil && !strings.Contains(addr, ":")) {
		return false
	}
	if hasCIDR {
		_, _, err := net.ParseCIDR(arg)
		return err == nil && cidr != ""
	}
	return true
}
