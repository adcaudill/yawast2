package tlscheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Grade{}) }

// emit reports f and records its rule for tls.grade.
func emit(env *engine.Env, f finding.Finding) {
	engine.Append(env.KB, facts.TLSRules, f.RuleID)
	env.Emit(f)
}

// Grade rates the server's TLS by Qualys SSL Labs' SSL Server Rating
// Guide (version 2009r, 2025-05-16): a score from protocol support (30%),
// key exchange (30%), and cipher strength (40%), turned into a letter, then
// capped by the guide's rules (T for trust, M for a name mismatch, F for the
// exploitable flaws, C and B for weaker configurations), with A- for
// warnings and A+ for none. It reads what the other TLS checks found, and
// the HSTS header for HTTPS sites, and sends nothing. The grade is an
// observation, beside Mozilla's profile (tls.config): SSL Labs' own grade
// for a site can differ where a check isn't run or a rule is read
// differently.
type Grade struct{}

func (Grade) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.grade",
		Name: "TLS grade",
		Description: "Rates the TLS configuration by SSL Labs' SSL Server Rating Guide (2009r), from what the other TLS " +
			"checks found: a letter grade with the score and the rules that capped it (an observation).",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"tls"},
		Observes:      []string{"tls.grade"},
	}
}

func (Grade) Run(_ context.Context, env *engine.Env) error {
	res, ok := engine.Get(env.KB, facts.TLSScan)
	if !ok || res == nil || res.Partial || (len(res.Versions) == 0 && !res.SSLv2) {
		return nil // no full enumeration: no grade
	}
	reg, err := tlsprobe.Default()
	if err != nil {
		return nil
	}
	in := gradeInput{res: res, reg: reg, rules: map[string]bool{}}
	for _, r := range engine.Slice(env.KB, facts.TLSRules) {
		in.rules[r] = true
	}
	if info, ok := engine.Get(env.KB, facts.TLS); ok && info.State != nil && len(info.State.PeerCertificates) > 0 {
		in.leaf = info.State.PeerCertificates[0]
	}
	g := rate(in)
	data := map[string]string{
		"guide":    "SSL Labs SSL Server Rating Guide 2009r",
		"score":    strconv.Itoa(g.score),
		"protocol": strconv.Itoa(g.protocol),
		"key":      strconv.Itoa(g.key),
		"cipher":   strconv.Itoa(g.cipher),
	}
	if len(g.caps) > 0 {
		data["capped_by"] = strings.Join(g.caps, "; ")
	}
	if len(g.warnings) > 0 {
		data["warnings"] = strings.Join(g.warnings, "; ")
	}
	addr := ""
	if info, ok := engine.Get(env.KB, facts.TLS); ok {
		addr = info.Addr
	}
	env.Observe(finding.Observation{Kind: "tls.grade", Subject: addr, Value: g.grade, Data: data})
	return nil
}

type gradeInput struct {
	res   *tlsprobe.Result
	reg   *tlsprobe.Registry
	leaf  *x509.Certificate
	rules map[string]bool // rules reported, and "hsts:checked"
}

type gradeResult struct {
	grade                        string
	score, protocol, key, cipher int
	caps, warnings               []string
}

// gradeOrder ranks grades, worst first; a cap applies when it's worse than
// the grade.
var gradeOrder = []string{"M", "T", "F", "E", "D", "C", "B", "A-", "A", "A+"}

func gradeRank(g string) int { return slices.Index(gradeOrder, g) }

// cipherBits is a suite cipher's strength in bits, as the guide's table 5
// counts it: 3DES as its key's 168 bits, as SSL Labs and testssl.sh do.
func cipherBits(s tlsprobe.Suite) int {
	c := s.Cipher
	switch {
	case s.NullCipher:
		return 0
	case s.Export || strings.Contains(c, "_40"):
		return 40
	case strings.Contains(c, "_56"):
		return 56
	case s.TripleDES:
		return 168
	case s.DES:
		return 56
	case strings.Contains(c, "_256") || strings.Contains(c, "CHACHA20") || strings.Contains(c, "28147") ||
		strings.Contains(c, "KUZNYECHIK") || strings.Contains(c, "MAGMA"):
		return 256
	}
	return 128 // AES_128, RC4_128, CAMELLIA_128, ARIA_128, SEED, IDEA, SM4
}

// keyScore is the guide's table 4 for one key (or DH group): RSA, DSA, and
// DH by modulus; EC by curve size, as testssl.sh reads the table.
func keyScore(kind string, bits int) int {
	if kind == "EC" {
		switch {
		case bits < 110:
			return 20
		case bits < 123:
			return 40
		case bits < 163:
			return 80
		case bits < 225:
			return 90
		}
		return 100
	}
	switch {
	case bits < 512:
		return 20
	case bits < 1024:
		return 40
	case bits < 2048:
		return 80
	case bits < 4096:
		return 90
	}
	return 100
}

// groupBits is an ECDHE group's size, for keyScore.
func groupBits(g tlsprobe.Group) int {
	n := strings.ToLower(g.Name)
	switch {
	case g.PostQuantum(), strings.Contains(n, "x448"), strings.Contains(n, "521"):
		return 521
	case strings.Contains(n, "384"):
		return 384
	case strings.Contains(n, "x25519"), strings.Contains(n, "256"):
		return 256
	case strings.Contains(n, "224"):
		return 224
	case strings.Contains(n, "192"):
		return 192
	case strings.Contains(n, "160"), strings.Contains(n, "163"):
		return 160
	}
	return 256
}

func rate(in gradeInput) gradeResult {
	res := in.res
	var g gradeResult
	caps := map[string][]string{}
	capTo := func(grade, why string) { caps[grade] = append(caps[grade], why) }
	warn := func(why string) { g.warnings = append(g.warnings, why) }
	has := func(rule string) bool { return in.rules[rule] }
	hasVersion := func(v uint16) bool { return slices.Contains(res.Versions, v) }

	// Category 1: protocols, the best's score and the worst's, halved.
	protoScore := map[uint16]int{tlsprobe.SSL30: 80, tlsprobe.TLS10: 90, tlsprobe.TLS11: 95,
		tlsprobe.TLS12: 100, tlsprobe.TLS13: 100}
	best, worst := 0, 100
	if res.SSLv2 {
		worst = 0
	}
	for _, v := range res.Versions {
		best, worst = max(best, protoScore[v]), min(worst, protoScore[v])
	}
	g.protocol = (best + worst) / 2

	// The suites, across versions.
	var suites []tlsprobe.Suite
	for _, v := range res.Versions {
		for _, id := range res.Suites[v] {
			if s, ok := in.reg.Suite(id); ok {
				suites = append(suites, s)
			}
		}
	}

	// Category 2: the weakest of the certificate's key, the DH group, and
	// the ECDHE groups offered; anonymous suites score 0, export 40.
	g.key = 100
	lower := func(sc int) { g.key = min(g.key, sc) }
	if in.leaf != nil {
		switch k := in.leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			lower(keyScore("RSA", k.N.BitLen()))
		case *ecdsa.PublicKey:
			lower(keyScore("EC", k.Curve.Params().BitSize))
		case ed25519.PublicKey:
			lower(keyScore("EC", 256))
		}
	}
	dhe, ecdhe := false, false
	for _, s := range suites {
		switch {
		case s.Anonymous:
			lower(0)
		case s.Export:
			lower(40)
		}
		dhe = dhe || s.DHE()
		ecdhe = ecdhe || s.ECDHE() || s.TLS13
	}
	if dhe && res.DH != nil {
		lower(keyScore("DH", res.DH.Bits))
	}
	if ecdhe {
		for _, id := range append(slices.Clone(res.Groups12), res.Groups13...) {
			if grp := in.reg.Group(id); !strings.HasPrefix(strings.ToLower(grp.Name), "ffdhe") {
				lower(keyScore("EC", groupBits(grp)))
			}
		}
	}
	if has("tls.cert.debian-weak-key") {
		lower(0)
	}

	// Category 3: the strongest cipher's score and the weakest's, halved.
	scoreBits := func(b int) int {
		switch {
		case b >= 256:
			return 100
		case b >= 128:
			return 80
		case b > 0:
			return 20
		}
		return 0
	}
	strongest, weakest := -1, 1<<20
	onlyRC4 := len(suites) > 0
	fs, aead := false, false
	for _, s := range suites {
		b := cipherBits(s)
		strongest, weakest = max(strongest, b), min(weakest, b)
		onlyRC4 = onlyRC4 && s.RC4
		fs = fs || s.ForwardSecret()
		aead = aead || s.AEAD || s.TLS13
	}
	if res.SSLv2 && len(suites) == 0 {
		strongest, weakest = 40, 40
	}
	if strongest >= 0 {
		g.cipher = (scoreBits(strongest) + scoreBits(weakest)) / 2
	}

	if g.protocol > 0 && g.key > 0 && g.cipher > 0 {
		g.score = (g.protocol*30)/100 + (g.key*30)/100 + (g.cipher*40)/100
	}
	switch {
	case g.score >= 80:
		g.grade = "A"
	case g.score >= 65:
		g.grade = "B"
	case g.score >= 50:
		g.grade = "C"
	case g.score >= 35:
		g.grade = "D"
	case g.score >= 20:
		g.grade = "E"
	default:
		g.grade = "F"
	}

	// The certificate: out of scope (M, T), or insecure (F).
	if has("tls.cert.hostname-mismatch") {
		capTo("M", "the certificate doesn't match the host name")
	}
	for rule, why := range map[string]string{
		"tls.cert.untrusted": "the certificate isn't trusted", "tls.cert.expired": "the certificate has expired",
		"tls.cert.not-yet-valid": "the certificate isn't valid yet", "tls.cert.revoked": "the certificate is revoked",
		"tls.cert.distrusted-ca": "the certificate's CA is distrusted", "tls.cert.signature-weak": "the certificate is signed with SHA-1",
	} {
		if has(rule) {
			capTo("T", why)
		}
	}
	if has("tls.cert.signature-broken") {
		capTo("F", "the certificate is signed with MD5 or MD2")
	}
	switch {
	case g.key <= 40:
		capTo("F", "an insecure key or DH group (key exchange score "+strconv.Itoa(g.key)+")")
	case g.key <= 80:
		capTo("B", "a weak key or DH group (key exchange score "+strconv.Itoa(g.key)+")")
	}

	// Protocols.
	if res.SSLv2 {
		capTo("F", "SSL 2.0 is offered")
	}
	if hasVersion(tlsprobe.SSL30) {
		if best == 80 {
			capTo("F", "SSL 3.0 is the best protocol")
		}
		capTo("B", "SSL 3.0 is offered")
	}
	if hasVersion(tlsprobe.TLS10) || hasVersion(tlsprobe.TLS11) {
		capTo("B", "TLS 1.0 or 1.1 is offered")
	}
	if !hasVersion(tlsprobe.TLS12) {
		capTo("C", "TLS 1.2 isn't offered")
	}
	if !hasVersion(tlsprobe.TLS13) {
		warn("TLS 1.3 isn't supported")
	}

	// Suites.
	if weakest >= 0 && weakest < 112 && len(suites) > 0 {
		capTo("F", "suites weaker than 112 bits are offered")
	}
	for _, s := range suites {
		if s.Export {
			capTo("F", "export suites are offered")
			break
		}
	}
	if onlyRC4 {
		capTo("F", "only RC4 suites are offered")
	}
	modern := func(pred func(tlsprobe.Suite) bool) bool {
		for _, v := range []uint16{tlsprobe.TLS11, tlsprobe.TLS12} {
			for _, id := range res.Suites[v] {
				if s, ok := in.reg.Suite(id); ok && pred(s) {
					return true
				}
			}
		}
		return false
	}
	if slices.ContainsFunc(suites, func(s tlsprobe.Suite) bool { return s.RC4 }) {
		capTo("B", "RC4 suites are offered")
		if modern(func(s tlsprobe.Suite) bool { return s.RC4 }) {
			capTo("C", "RC4 is used with TLS 1.1 or later")
		}
	}
	if modern(func(s tlsprobe.Suite) bool { return s.TripleDES || s.IDEA || s.RC2 || s.DES }) {
		capTo("C", "64-bit block ciphers (3DES, DES, IDEA, RC2) are used with TLS 1.1 or later (SWEET32)")
	}
	if len(suites) > 0 && !fs {
		capTo("B", "forward secrecy isn't supported")
	}
	if len(suites) > 0 && !aead {
		capTo("B", "no AEAD suite is offered")
	}
	if res.DH != nil && dhe && res.DH.Bits < 1024 {
		capTo("F", "DH parameters under 1024 bits")
	}

	// Vulnerabilities and features.
	for rule, c := range map[string][2]string{
		"tls.heartbleed":            {"F", "vulnerable to Heartbleed"},
		"tls.ccs-injection":         {"F", "vulnerable to CCS injection (CVE-2014-0224)"},
		"tls.ticketbleed":           {"F", "vulnerable to Ticketbleed"},
		"tls.robot":                 {"F", "vulnerable to ROBOT"},
		"tls.cbc.poodle-tls":        {"F", "vulnerable to POODLE over TLS"},
		"tls.cbc.padding-oracle":    {"F", "a CBC padding oracle (GOLDENDOODLE, Zombie POODLE, and the like)"},
		"tls.poodle":                {"C", "vulnerable to POODLE (SSL 3.0 with CBC)"},
		"tls.compression":           {"C", "TLS compression (CRIME)"},
		"tls.cert.incomplete-chain": {"B", "the certificate chain is incomplete"},
	} {
		if has(rule) {
			capTo(c[0], c[1])
		}
	}
	if has("tls.renegotiation.insecure") {
		warn("secure renegotiation isn't supported")
	}
	if in.rules["hsts:checked"] {
		switch {
		case has("http.headers.hsts.missing"):
			warn("HSTS isn't enabled")
		case has("http.headers.hsts.weak"):
			warn("HSTS max-age is under 180 days")
		}
	}

	// The worst cap applies; A+ for none and no warnings, A- for warnings.
	worstCap := ""
	for c := range caps {
		if worstCap == "" || gradeRank(c) < gradeRank(worstCap) {
			worstCap = c
		}
	}
	switch {
	case worstCap == "M" || worstCap == "T":
		g.grade = worstCap
	case worstCap != "" && gradeRank(worstCap) < gradeRank(g.grade):
		g.grade = worstCap
	case worstCap == "" && g.grade == "A" && len(g.warnings) == 0:
		g.grade = "A+"
	case g.grade == "A" && len(g.warnings) > 0:
		g.grade = "A-"
	}
	for _, c := range gradeOrder {
		for _, why := range caps[c] {
			g.caps = append(g.caps, c+": "+why)
		}
	}
	sort.Strings(g.warnings)
	return g
}
