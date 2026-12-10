// Package secrets finds credentials in response bodies: API keys, tokens,
// private keys, and connection strings with passwords. Patterns are chosen
// for precision (fixed prefixes, lengths, and alphabets), and matches that
// look like documentation placeholders are dropped. Matched values are
// masked before they are reported.
package secrets

import (
	"regexp"
	"strings"
)

// Kind ranks a match: Secret for credentials that grant access on their
// own; Key for keys that are often public by design (browser API keys) or
// identify rather than authenticate (an AWS access key ID).
type Kind int

const (
	Secret Kind = iota
	Key
)

// Match is a credential found in a body.
type Match struct {
	Type  string // what it is, e.g. "AWS secret access key"
	Kind  Kind
	Value string // the matched credential (unmasked: mask before reporting)
}

type pattern struct {
	typ  string
	kind Kind
	re   *regexp.Regexp
	// group is the capture group holding the credential (0: the match).
	group int
}

var patterns = []pattern{
	{typ: "private key", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{20,}?-----END`)},
	{typ: "AWS secret access key", re: regexp.MustCompile(`(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b`), group: 1},
	{typ: "GitHub token", re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b`)},
	{typ: "GitLab token", re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20}\b`)},
	{typ: "Slack token", re: regexp.MustCompile(`\bxox[abprs]-[0-9]{8,}-[0-9A-Za-z-]{20,}\b`)},
	{typ: "Slack webhook", re: regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}`)},
	{typ: "Discord webhook", re: regexp.MustCompile(`https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,70}`)},
	{typ: "Stripe secret key", re: regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{24,99}\b`)},
	{typ: "SendGrid API key", re: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`)},
	{typ: "Twilio API key", re: regexp.MustCompile(`\bSK[0-9a-f]{32}\b`)},
	{typ: "npm token", re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{typ: "OpenAI API key", re: regexp.MustCompile(`\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}\b`)},
	{typ: "Anthropic API key", re: regexp.MustCompile(`\bsk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_-]{80,}\b`)},
	{typ: "Google OAuth client secret", re: regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_-]{28}\b`)},
	{typ: "Azure storage account key", re: regexp.MustCompile(`AccountKey=([A-Za-z0-9+/]{86}==)`), group: 1},
	// A username and a password assigned one after the other in a script
	// (Juice Shop's testingUsername=`testing@juice-sh.op`;
	// testingPassword=`IamUsedForTesting`): a pair is far more specific
	// than a password alone, which labels and field names say everywhere.
	{typ: "username and password in code", re: regexp.MustCompile("(?i)\\b\\w*(?:user(?:name)?|login|email)\\s*[:=]\\s*[\"'`][^\"'`\\s]{3,64}[\"'`]\\s*[,;]\\s*(?:(?:this|self)\\.)?\\w*pass(?:word|wd)?\\s*[:=]\\s*[\"'`]([^\"'`\\s]{6,64})[\"'`]"), group: 1},
	{typ: "connection string with a password", re: regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^:@/\s"'<>]{1,64}:([^@/\s"'<>]{3,128})@[A-Za-z0-9.-]+`), group: 1},
	{typ: "Google API key", kind: Key, re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{typ: "AWS access key ID", kind: Key, re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
}

// placeholder recognizes values from documentation and templates.
var placeholder = regexp.MustCompile(`(?i)example|sample|dummy|placeholder|your[_-]?|xxxxx|changeme|redacted|\*\*\*|\.\.\.|\$\{|<[a-z_]+>|\{\{|^(?:pass(?:word)?|secret|pwd)$`)

// lowEntropy drops values made of very few distinct characters (00000000,
// abababab), which are placeholders too.
func lowEntropy(s string) bool {
	seen := map[rune]bool{}
	for _, r := range s {
		seen[r] = true
	}
	return len(seen) < 6
}

// Find returns the credentials in body, each value once.
func Find(body []byte) []Match {
	var out []Match
	seen := map[string]bool{}
	for _, p := range patterns {
		for _, m := range p.re.FindAllSubmatch(body, 20) {
			v := string(m[p.group])
			check := v
			if p.typ == "private key" {
				check = strings.SplitN(v, "\n", 2)[0] // the header line, not the base64
			}
			if seen[v] || placeholder.MatchString(check) || (p.typ != "private key" && lowEntropy(v)) {
				continue
			}
			seen[v] = true
			out = append(out, Match{Type: p.typ, Kind: p.kind, Value: v})
		}
	}
	return out
}

// Mask shows enough of a credential to recognize it: its first and last
// four characters (a private key: its header line).
func Mask(m Match) string {
	if m.Type == "private key" {
		return strings.SplitN(m.Value, "-----", 3)[1]
	}
	v := m.Value
	if len(v) <= 12 {
		return v[:2] + strings.Repeat("*", len(v)-2)
	}
	return v[:4] + strings.Repeat("*", 8) + v[len(v)-4:]
}
