// Package ldapi detects LDAP injection: input concatenated into an LDAP
// search filter.
package ldapi

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

// Rule is LDAP injection's rule; auth.ldap-login reports it too.
const Rule = "inject.ldap"

// Check tests each injection point for input that reaches an LDAP search
// filter unescaped, and reports it only when the directory is shown to
// read the input as filter syntax, each way something no other backend
// does. Validated on PHP, ldap3, JNDI, ldapjs, go-ldap, and
// System.DirectoryServices.Protocols, and Moonraker, in test/labs/ldap:
//
//   - a filter error: ")(" appended breaks the filter, and the response
//     carries an LDAP library's filter error, where letters appended don't;
//   - a condition: from a value that finds an entry, ")(objectClass=*"
//     appended (true for any entry) and ")(!(objectClass=*)" (false)
//     answer differently, as the value and no match do, twice;
//   - an escape and a wildcard: the value with its first letter written as
//     an RFC 4515 escape (\61lice) finds what the value does, and with
//     another letter's escape finds nothing, which only an LDAP filter
//     decodes; and the value with its last letter replaced by "*" finds
//     what the value does.
//
// A value that finds an entry is the point's own, a configured username
// (--username, --login-user) in a field named like one, or, failing those,
// a letter followed by "*" where "*" alone finds something.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.ldap",
		Name: "LDAP injection",
		Description: "Sends LDAP filter syntax in parameters: a broken filter's error, conditions true and false, and " +
			"an RFC 4515 escape and a wildcard that only an LDAP filter reads, each against a value that finds an entry.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "ldap"},
		Rules:         []string{Rule},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	var users []string
	users = append(users, env.Settings.Usernames...)
	if u := env.Settings.Auth.Primary().User(); u != "" {
		users = append(users, u)
	}
	short := facts.Shorten(env)
	defer short.Note()
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.Location == inject.LocPath || !env.AllowsPoint(p) {
			continue
		}
		// Every payload needs a parenthesis or an asterisk.
		probe := facts.Survival(ctx, env, p)
		if probe.InputRemoved('(') && probe.InputRemoved('*') {
			continue
		}
		t := &tester{env: env, p: p, users: users, short: short.Is(ctx, p)}
		if f := t.run(ctx); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

type tester struct {
	env   *engine.Env
	p     inject.Point
	users []string
	short bool     // the address refuses every value: only the filter error is tried
	sent  []string // every value sent, stripped from responses before comparing
}

func (t *tester) send(ctx context.Context, v string) *httpx.Exchange {
	t.sent = append(t.sent, v)
	if j, err := json.Marshal(v); err == nil {
		t.sent = append(t.sent, strings.Trim(string(j), `"`)) // as a JSON message quotes it
	}
	req, err := t.p.Build(ctx, v, inject.Replace)
	if err != nil {
		return nil
	}
	ex, err := t.env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	return ex
}

// text is a body as messages read: entities decoded.
func text(ex *httpx.Exchange) string { return html.UnescapeString(string(ex.Body)) }

// ldapErrors are LDAP libraries' errors for a filter that doesn't parse,
// and the exceptions that carry them.
var ldapErrors = regexp.MustCompile(`Bad search filter|InvalidSearchFilterException|Filter Compile Error|` +
	`ldap: error parsing filter|The search filter is invalid|LDAPInvalidFilterError|ldap\.FILTER_ERROR|` +
	`Net::LDAP::FilterSyntaxInvalidError|Unbalanced parenthesis in (?:LDAP )?filter|LDAP filter (?:is )?(?:invalid|malformed)|` +
	`invalid LDAP filter|ldap_search(?:_ext)?(?:_s)?\(\)|LdapErr: DSID-[0-9A-F]+|Missing 'equals'`)

func (t *tester) finding(technique, payload string, ex *httpx.Exchange, highlight string, data map[string]string) *finding.Finding {
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = highlight
	data["technique"] = technique
	ev.Data = data
	return &finding.Finding{
		RuleID: Rule, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: t.p.URL.String(), Method: t.p.Method, Parameter: t.p.Name, ParameterIn: string(t.p.Location)},
		Evidence: ev,
	}
}

func (t *tester) run(ctx context.Context) *finding.Finding {
	base := t.send(ctx, t.p.Value)
	if base == nil || ldapErrors.MatchString(text(base)) {
		return nil
	}
	if f := t.filterError(ctx); f != nil {
		return f
	}
	if t.short {
		return nil
	}
	return t.boolean(ctx, base)
}

// filterError appends ")(", which no filter can hold, and a control of
// letters.
func (t *tester) filterError(ctx context.Context) *finding.Finding {
	payload := t.p.Value + ")(" + "yw" + strings.ToLower(inject.Letters(4))
	ex := t.send(ctx, payload)
	if ex == nil {
		return nil
	}
	m := ldapErrors.FindString(text(ex))
	if m == "" {
		return nil
	}
	ctl := t.send(ctx, t.p.Value+"yw"+strings.ToLower(inject.Letters(6)))
	if ctl == nil || ldapErrors.MatchString(text(ctl)) {
		return nil
	}
	return t.finding("filter error", payload, ex, m, map[string]string{
		"error": m, "shown": fmt.Sprintf("%q appended broke the filter (%s); letters appended didn't", ")(", m)})
}

// probe is a request and its response.
type probe struct {
	value string
	ex    *httpx.Exchange
}

// session holds a comparison: responses for a value that finds an entry
// (hit) and for one that finds nothing (miss).
type session struct {
	t         *tester
	cmp       *inject.Comparer
	hit, miss probe
}

// same compares two responses, without the values sent: the longest first,
// so a value inside another ("*" in "a*") doesn't leave the rest behind.
func (s *session) same(a, b *httpx.Exchange) bool {
	strip := slices.Clone(s.t.sent)
	slices.SortFunc(strip, func(x, y string) int { return len(y) - len(x) })
	return s.cmp.Same(a, b, slices.Compact(strip)...)
}

// like reports whether value's response is like ref's, twice.
func (s *session) like(ctx context.Context, value string, ref *httpx.Exchange) (*httpx.Exchange, bool) {
	ex := s.t.send(ctx, value)
	if ex == nil || ldapErrors.MatchString(text(ex)) || !s.same(ex, ref) {
		return ex, false
	}
	again := s.t.send(ctx, value)
	return ex, again != nil && s.same(again, ref)
}

// holds sends the values again, after a fresh random value: those that
// found an entry still do (unlike the random value, which still finds
// nothing), and those that found nothing still don't. A server whose
// answers change for reasons of its own (its state, under the scan's other
// requests) fails it: they're sent twice each, in random order, so that a
// page that changes once, or by turns, doesn't answer like a filter.
func (s *session) holds(ctx context.Context, hits, misses []string) bool {
	random := s.t.send(ctx, "yw"+strings.ToLower(inject.Letters(10)))
	if random == nil || !s.same(random, s.miss.ex) {
		return false
	}
	all := slices.Concat(hits, misses, hits, misses)
	rand.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	for _, v := range all {
		if ex := s.t.send(ctx, v); ex == nil || s.same(ex, random) != slices.Contains(misses, v) {
			return false
		}
	}
	return true
}

// userish names fields that hold an account name.
var userish = regexp.MustCompile(`(?i)user|login|uid|e?mail|account|member|^cn$|^name$|^sAMAccountName$`)

// plain is a value safe to build payloads from: letters, digits, and the
// usual punctuation of names and addresses, nothing LDAP gives a meaning.
var plain = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._@+ -]{1,63}$`)

// letterOrder is the order letters are tried after "*": most common first
// in names.
const letterOrder = "aeirnosltcmdjbkhgpfuvwyzxq"

func (t *tester) boolean(ctx context.Context, base *httpx.Exchange) *finding.Finding {
	again := t.send(ctx, t.p.Value)
	if again == nil {
		return nil
	}
	cmp := inject.NewComparer(base, again)
	if !cmp.Same(base, again) {
		return nil
	}
	s := &session{t: t, cmp: cmp}
	rnd := "yw" + strings.ToLower(inject.Letters(8))
	miss := t.send(ctx, rnd)
	if miss == nil || ldapErrors.MatchString(text(miss)) {
		return nil
	}
	s.miss = probe{rnd, miss}

	// A value that finds an entry: the point's own, or a known account.
	candidates := []string{t.p.Value}
	if userish.MatchString(t.p.Name) {
		candidates = append(candidates, t.users...)
	}
	for _, c := range slices.Compact(candidates) {
		if !plain.MatchString(c) {
			continue
		}
		ex := base
		if c != t.p.Value {
			if ex = t.send(ctx, c); ex == nil {
				continue
			}
		}
		if s.same(ex, miss) || ldapErrors.MatchString(text(ex)) {
			continue
		}
		s.hit = probe{c, ex}
		if f := s.condition(ctx); f != nil {
			return f
		}
		if f := s.escapeAndWildcard(ctx); f != nil {
			return f
		}
	}
	// None: "*" alone, and a letter followed by "*".
	star := t.send(ctx, "*")
	if star == nil || s.same(star, miss) || ldapErrors.MatchString(text(star)) {
		return nil
	}
	return s.prefixes(ctx)
}

// condition appends a condition true for any entry and one false for any:
// in an AND, the true one finds what the value does and the false one
// nothing; in an OR, the false one finds what the value does and the true
// one more.
func (s *session) condition(ctx context.Context) *finding.Finding {
	v := s.hit.value
	// True and false for any entry, with nothing a schema check refuses.
	tp := v + ")(objectClass=*"
	fp := v + ")(!(objectClass=*)"
	var te, fe *httpx.Exchange
	for round := range 2 {
		// The second time false first: a page whose answer alternates
		// with the requests answers by turn, not by condition.
		if round == 0 {
			te, fe = s.t.send(ctx, tp), s.t.send(ctx, fp)
		} else {
			fe = s.t.send(ctx, fp)
			te = s.t.send(ctx, tp)
		}
		if te == nil || fe == nil || ldapErrors.MatchString(text(te)) || ldapErrors.MatchString(text(fe)) || s.same(te, fe) {
			return nil
		}
		and := s.same(te, s.hit.ex) && s.same(fe, s.miss.ex) // (&(attr=v)(objectClass=*)...)
		or := s.same(fe, s.hit.ex) && !s.same(te, s.miss.ex) && te.Response.StatusCode == s.hit.ex.Response.StatusCode
		if !and && !or {
			return nil
		}
		// In an AND, a condition on an attribute no entry has finds
		// nothing, unlike objectClass's: text the payloads are only words
		// in (a full-text search, a page showing what it saved: BookStack's
		// term and a page's summary) answers it like the true one.
		if and && round == 0 {
			cp := v + ")(yw" + strings.ToLower(inject.Letters(8)) + "=*"
			if ce := s.t.send(ctx, cp); ce == nil || s.same(ce, te) {
				return nil
			}
		}
	}
	// Six more, in an order nothing else follows: other checks work on the
	// site meanwhile, and a page that shows what was last sent to it, or
	// what they add, may have answered the above by chance.
	for _, isTrue := range []bool{true, false, rand.IntN(2) == 0, rand.IntN(2) == 0, rand.IntN(2) == 0, rand.IntN(2) == 0} { //nolint:gosec // an order, not a secret
		p, like := tp, te
		if !isTrue {
			p, like = fp, fe
		}
		if ex := s.t.send(ctx, p); ex == nil || !s.same(ex, like) {
			return nil
		}
	}
	f := s.t.finding("condition", tp+"  /  "+fp, fe, "", map[string]string{
		"true_payload": tp, "false_payload": fp,
		"shown": fmt.Sprintf("%q answered like %q (which finds an entry) or found more, %q like a value that finds nothing, "+
			"or the other way about, twice: the input adds a condition to the filter", tp, v, fp)})
	if f != nil {
		f.Evidence.Diff = inject.DiffLines(te, fe, tp, fp, v)
	}
	return f
}

// escape writes a letter as an RFC 4515 escape.
func escape(c byte) string { return fmt.Sprintf(`\%02x`, c) }

// other is a lowercase letter other than c (and other than d).
func other(c, d byte) byte {
	for _, x := range []byte("qzxjk") {
		if x != c|0x20 && x != d|0x20 {
			return x
		}
	}
	return 'q'
}

// escapeAndWildcard escapes the value's first letter, then another letter
// in its place, and replaces its last letter with "*".
func (s *session) escapeAndWildcard(ctx context.Context) *finding.Finding {
	v := s.hit.value
	if len(v) < 3 {
		return nil
	}
	w := other(v[0], v[len(v)-1])
	// The value with another first letter must find nothing, unescaped.
	if _, ok := s.like(ctx, string(w)+v[1:], s.miss.ex); !ok {
		return nil
	}
	hex := escape(v[0]) + v[1:]
	hexEx, ok := s.like(ctx, hex, s.hit.ex)
	if !ok {
		return nil
	}
	if _, ok := s.like(ctx, escape(w)+v[1:], s.miss.ex); !ok {
		return nil
	}
	wild := v[:len(v)-1] + "*"
	if _, ok := s.like(ctx, wild, s.hit.ex); !ok {
		return nil
	}
	if !s.holds(ctx, []string{hex, wild}, []string{escape(w) + v[1:]}) {
		return nil
	}
	return s.t.finding("escape and wildcard", hex+"  /  "+wild, hexEx, "", map[string]string{
		"escape_payload": hex, "wildcard_payload": wild,
		"shown": fmt.Sprintf("%q (an RFC 4515 escape of %q) finds what %q does while %q finds nothing, and %q finds it too: "+
			"the input is read as LDAP filter syntax", hex, v[:1], v, escape(w)+v[1:], wild)})
}

// prefixes finds a letter that, followed by "*", finds an entry, and one
// that doesn't, then escapes them.
func (s *session) prefixes(ctx context.Context) *finding.Finding {
	var hit, miss byte
	var hitEx *httpx.Exchange
	for i := range len(letterOrder) {
		c := letterOrder[i]
		ex := s.t.send(ctx, string(c)+"*")
		if ex == nil || ldapErrors.MatchString(text(ex)) {
			return nil
		}
		switch {
		case !s.same(ex, s.miss.ex) && hit == 0:
			hit, hitEx = c, ex
		case s.same(ex, s.miss.ex) && miss == 0:
			miss = c
		}
		if hit != 0 && miss != 0 {
			break
		}
	}
	if hit == 0 || miss == 0 {
		return nil
	}
	s.hit = probe{string(hit) + "*", hitEx}
	if f := s.condition(ctx); f != nil {
		return f
	}
	hex := escape(hit) + "*"
	hexEx, ok := s.like(ctx, hex, hitEx)
	if !ok {
		return nil
	}
	if _, ok := s.like(ctx, escape(miss)+"*", s.miss.ex); !ok {
		return nil
	}
	if !s.holds(ctx, []string{string(hit) + "*", hex}, []string{string(miss) + "*", escape(miss) + "*"}) {
		return nil
	}
	return s.t.finding("escape and wildcard", hex, hexEx, "", map[string]string{
		"escape_payload": hex, "wildcard_payload": string(hit) + "*",
		"shown": fmt.Sprintf("%q finds an entry and %q none, as a random value; %q (an RFC 4515 escape) finds what %q does, "+
			"and %q what %q does: the input is read as LDAP filter syntax, wildcards included",
			string(hit)+"*", string(miss)+"*", hex, string(hit)+"*", escape(miss)+"*", string(miss)+"*")})
}
