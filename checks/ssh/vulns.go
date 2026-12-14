package ssh

import (
	"context"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/sshx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Vulnerabilities{}) }

const (
	ruleRegreSSHion    = "ssh.openssh.cve-2024-6387"
	ruleOpenSSHFree    = "ssh.openssh.cve-2023-25136"
	ruleOpenSSHDoS     = "ssh.openssh.cve-2025-26466"
	ruleOpenSSHEnum    = "ssh.openssh.user-enumeration"
	ruleLibSSHBypass   = "ssh.libssh.cve-2018-10933" //nolint:gosec // a rule ID, not a credential
	ruleErlangRCE      = "ssh.erlang.cve-2025-32433"
	ruleDropbearFormat = "ssh.dropbear.cve-2016-7406"
)

// nums reads a version's numbers: "9.6p1" is 9, 6, 1; "2016.74" is 2016,
// 74; "5.2.9" is 5, 2, 9.
func nums(v string) []int {
	var out []int
	n, in := 0, false
	for _, c := range v + "." {
		if c >= '0' && c <= '9' {
			n, in = n*10+int(c-'0'), true
			continue
		}
		if in {
			out = append(out, n)
			n, in = 0, false
		}
	}
	return out
}

// cmp compares two versions by their numbers.
func cmp(a, b string) int {
	na, nb := nums(a), nums(b)
	for i := 0; i < len(na) || i < len(nb); i++ {
		x, y := 0, 0
		if i < len(na) {
			x = na[i]
		}
		if i < len(nb) {
			y = nb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func between(v, lo, hi string) bool { return cmp(v, lo) >= 0 && cmp(v, hi) < 0 } // lo <= v < hi

// advisory is a known vulnerability of an SSH server's versions.
type advisory struct {
	rule, cve, product string
	affected           func(v string) bool
	// fixed are distributions' fixed revisions for an upstream version:
	// "8.9p1 Ubuntu" is fixed from "3ubuntu0.10" (the banner's comment,
	// "Ubuntu-3ubuntu0.10").
	fixed map[string]string
	what  string
}

var advisories = []advisory{
	{rule: ruleRegreSSHion, cve: "CVE-2024-6387", product: "openssh",
		affected: func(v string) bool { return cmp(v, "4.4p1") < 0 || between(v, "8.5p1", "9.8p1") },
		fixed: map[string]string{"8.9p1 Ubuntu": "3ubuntu0.10", "9.3p1 Ubuntu": "1ubuntu3.6", "9.6p1 Ubuntu": "3ubuntu13.3",
			"9.2p1 Debian": "2+deb12u3"},
		what: "a signal handler race in sshd (regreSSHion): unauthenticated code execution as root on glibc systems"},
	{rule: ruleOpenSSHFree, cve: "CVE-2023-25136", product: "openssh",
		affected: func(v string) bool { return cmp(v, "9.1p1") == 0 },
		what:     "a double free in sshd's pre-authentication code"},
	{rule: ruleOpenSSHDoS, cve: "CVE-2025-26466", product: "openssh",
		affected: func(v string) bool { return between(v, "9.5p1", "9.9p2") },
		what:     "unauthenticated memory and CPU exhaustion through SSH2_MSG_PING packets"},
	{rule: ruleOpenSSHEnum, cve: "CVE-2018-15473", product: "openssh",
		affected: func(v string) bool { return cmp(v, "7.8") < 0 },
		what:     "user enumeration: sshd answers differently for users that exist (CVE-2018-15473, and CVE-2016-6210 before 7.3)"},
	{rule: ruleLibSSHBypass, cve: "CVE-2018-10933", product: "libssh",
		affected: func(v string) bool { return between(v, "0.6.0", "0.7.6") || between(v, "0.8.0", "0.8.4") },
		what:     "authentication bypass: a client sending SSH2_MSG_USERAUTH_SUCCESS is let in without credentials"},
	{rule: ruleErlangRCE, cve: "CVE-2025-32433", product: "erlang",
		affected: func(v string) bool {
			switch {
			case cmp(v, "5.2") >= 0:
				return cmp(v, "5.2.10") < 0
			case cmp(v, "5.1") >= 0:
				return cmp(v, "5.1.4.8") < 0
			case cmp(v, "4.15") >= 0:
				return cmp(v, "4.15.3.12") < 0
			}
			return true // older, unsupported lines aren't fixed
		},
		what: "unauthenticated code execution: Erlang/OTP's SSH daemon runs connection protocol messages sent before authentication"},
	{rule: ruleDropbearFormat, cve: "CVE-2016-7406", product: "dropbear",
		affected: func(v string) bool { return v != "" && cmp(v, "2016.74") < 0 },
		what:     "a format string flaw in the user name, and others fixed in 2016.74 (CVE-2016-7406 to 7409)"},
}

// Vulnerabilities reports known vulnerabilities of the server's software
// version: OpenSSH (regreSSHion and others), libssh's authentication
// bypass, Erlang/OTP's pre-authentication code execution, and old
// Dropbear. A distribution's build (a banner comment like
// Ubuntu-3ubuntu0.10) may carry the fix without a new upstream version:
// where yawast knows the fixed revision, it compares; otherwise the finding
// is tentative.
type Vulnerabilities struct{}

func (Vulnerabilities) Meta() engine.Meta {
	return engine.Meta{
		ID:   "ssh.vulnerabilities",
		Name: "SSH server vulnerabilities by version",
		Description: "Reports known vulnerabilities of the server's version: OpenSSH (CVE-2024-6387, CVE-2023-25136, " +
			"CVE-2025-26466, user enumeration), libssh (CVE-2018-10933), Erlang/OTP (CVE-2025-32433), and Dropbear.",
		// Final: after the sign-in methods (CVE-2026-123158 needs password
		// sign-in) and the dangerous test of it.
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		After:         []string{"ssh.sshole"},
		Tags:          []string{"ssh"},
		Rules: []string{ruleRegreSSHion, ruleOpenSSHFree, ruleOpenSSHDoS, ruleOpenSSHEnum, ruleLibSSHBypass, ruleErlangRCE,
			ruleDropbearFormat, ruleSSHole},
	}
}

// distro reads a banner comment: "Ubuntu-3ubuntu0.10" is Ubuntu, revision
// 3ubuntu0.10; "Debian-2+deb12u3" is Debian, 2+deb12u3.
func distro(comments string) (string, string) {
	first, _, _ := strings.Cut(strings.TrimSpace(comments), " ")
	name, rev, ok := strings.Cut(first, "-")
	if !ok {
		return first, ""
	}
	return name, rev
}

func (Vulnerabilities) Run(_ context.Context, env *engine.Env) error {
	s, ok := engine.Get(env.KB, serverFact)
	if !ok {
		return nil
	}
	assess(env, s.Banner)
	assessSSHole(env, s.Banner)
	return nil
}

func assess(env *engine.Env, b sshx.Banner) {
	for _, a := range advisories {
		if b.Product != a.product || b.Version == "" || !a.affected(b.Version) {
			continue
		}
		conf := finding.ConfidenceFirm
		data := map[string]string{"cve": a.cve, "software": b.Software, "version": b.Version, "banner": b.Raw}
		how := b.Software + " is in the affected versions: " + a.what
		// Recent OpenSSH banners leave out the portable release's patch
		// level (OpenSSH_9.9, not 9.9p2): where it decides, it's unknown.
		if a.product == "openssh" && !strings.Contains(b.Version, "p") && !a.affected(b.Version+"p99") {
			conf = finding.ConfidenceTentative
			how += "; the banner doesn't give the patch level (" + b.Version + "p1 or later), which decides"
		}
		if b.Comments != "" {
			name, rev := distro(b.Comments)
			if fixed, known := a.fixed[b.Version+" "+name]; known && rev != "" {
				if cmp(rev, fixed) >= 0 {
					continue // the distribution's fixed build
				}
				data["fixed_in"] = name + " " + fixed
				how += "; " + name + "'s fix is in " + fixed + ", and the server's build is " + rev
			} else {
				conf = finding.ConfidenceTentative
				how += "; " + b.Comments + " may be a distribution build with the fix backported"
			}
		}
		data["how"] = how
		emit(env, a.rule, conf, "", b.Raw, data)
	}
}
