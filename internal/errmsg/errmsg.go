// Package errmsg detects detailed error messages (stack traces, framework
// and database errors) in HTTP responses.
//
// The rules come from August Detlefsen's Burp Suite extension
// (https://github.com/augustd/burp-suite-error-message-checks), embedded with
// the author's permission; see THIRD_PARTY.md. Each line of match-rules.tab
// is: pattern, capture group, platform, severity, confidence (any further
// columns are ignored, as in the extension).
package errmsg

import (
	"bufio"
	"bytes"
	_ "embed"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// embeddedRules is upstream's file as published: scripts/update-error-rules.sh
// replaces it, so yawast's changes never go in it. Changes to upstream's
// rules go in overrides; yawast's own rules in localRules.
//
//go:embed match-rules.tab
var embeddedRules []byte

// localRules are yawast's own rules, read after upstream's.
//
//go:embed match-rules.local.tab
var localRules []byte

// SourceURL is where the rules are maintained.
const SourceURL = "https://raw.githubusercontent.com/augustd/burp-suite-error-message-checks/master/src/main/resources/burp/match-rules.tab"

// Rule is one error-message signature.
type Rule struct {
	Pattern    *regexp.Regexp
	Group      int
	Platform   string // e.g. "ASP.Net", "Python", "MySQL"
	Severity   string // as given by the data: Information, Low, Medium, High
	Confidence string // as given by the data: Tentative, Firm, Certain
}

// Database reports whether the rule identifies a database error.
func (r Rule) Database() bool { return databases[strings.ToLower(r.Platform)] }

var databases = map[string]bool{
	"db2": true, "firebird": true, "hypersql": true, "informix": true, "ingres db": true, "maria": true,
	"microsoft sql server": true, "mongodb": true, "mysql": true, "oracle": true, "postgresql": true,
	"sap maxdb": true, "sqlite": true, "sybase": true,
}

// overrides adjust upstream patterns that are too broad for a scanner that
// checks every page. Keys are exact upstream patterns: a test fails when one
// is no longer in upstream's file (the weekly refresh changed it), so a fix
// isn't lost unnoticed.
var overrides = map[string]string{
	// An ASP.NET stack frame's offset follows on the same line: across a
	// line break (\s), a Java stack trace's frames matched too (Tomcat's
	// error pages).
	`([A-Za-z]{1,32}\.)+[A-Za-z]{0,32}\(([A-Za-z0-9]+\s+[A-Za-z0-9]+[,\s]*)*\)\s+\+{1}\d+`: `([A-Za-z]{1,32}\.)+[A-Za-z]{0,32}\(([A-Za-z0-9]+\s+[A-Za-z0-9]+[,\s]*)*\)[ \t]+\+{1}\d+`,
	// WebSEAL error codes are 8 hex digits; without boundaries they match
	// inside hashes and fingerprinted asset names.
	`132120c8|38ad52fa|38cf013d|38cf0259|38cf025a|38cf025b|38cf025c|38cf025d|38cf025e|38cf025f|38cf0421|38cf0424|38cf0425|38cf0427|38cf0428|38cf0432|38cf0434|38cf0437|38cf0439|38cf0442|38cf07aa|38cf08cc|38cf04d7|38cf04c6|websealerror`: `\b(?:132120c8|38ad52fa|38cf013d|38cf0259|38cf025a|38cf025b|38cf025c|38cf025d|38cf025e|38cf025f|38cf0421|38cf0424|38cf0425|38cf0427|38cf0428|38cf0432|38cf0434|38cf0437|38cf0439|38cf0442|38cf07aa|38cf08cc|38cf04d7|38cf04c6|websealerror)\b`,
}

// javaQuantifiers converts Java possessive quantifiers, which RE2 lacks, to
// greedy ones; the difference only affects backtracking performance.
var javaQuantifiers = strings.NewReplacer("}+", "}", "++", "+", "*+", "*", "?+", "?")

// Parse reads rules in match-rules.tab format. Rules whose patterns cannot
// be compiled are skipped and reported in skipped.
func Parse(data []byte) (rules []Rule, skipped []string, err error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(text) == "" || strings.HasPrefix(text, "#") {
			continue
		}
		f := strings.Split(text, "\t")
		if len(f) < 5 {
			skipped = append(skipped, fmt.Sprintf("line %d: expected 5 fields, got %d", line, len(f)))
			continue
		}
		pattern := f[0]
		if o, ok := overrides[pattern]; ok {
			pattern = o
		} else {
			pattern = javaQuantifiers.Replace(pattern)
		}
		re, cerr := regexp.Compile(pattern)
		if cerr != nil {
			skipped = append(skipped, fmt.Sprintf("line %d: %v", line, cerr))
			continue
		}
		group, gerr := strconv.Atoi(strings.TrimSpace(f[1]))
		if gerr != nil || group < 0 || group > re.NumSubexp() {
			group = 0
		}
		rules = append(rules, Rule{
			Pattern: re, Group: group,
			Platform:   strings.TrimSpace(f[2]),
			Severity:   strings.TrimSpace(f[3]),
			Confidence: strings.TrimSpace(f[4]),
		})
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	if len(rules) == 0 {
		return nil, skipped, fmt.Errorf("no usable rules")
	}
	return rules, skipped, nil
}

// Default returns the embedded rules: upstream's (with overrides), then
// yawast's own.
func Default() []Rule {
	rules, _, err := Parse(embeddedRules)
	if err != nil {
		panic("errmsg: embedded rules: " + err.Error())
	}
	local, _, err := Parse(localRules)
	if err != nil {
		panic("errmsg: local rules: " + err.Error())
	}
	return append(rules, local...)
}

// Match is a rule that matched a response body.
type Match struct {
	Rule    Rule
	Text    string // the matched text (capture group), at most maxText bytes
	Context string // the match with surrounding text
	// Offset is where the match starts in the text searched (for HTML,
	// without its scripts and styles).
	Offset int
}

// maxText bounds a match's text: a pattern ending in .* runs to the end of
// the line, and minified JSON is one line (Keycloak's /admin/serverinfo:
// a finding of 800 KB).
const maxText = 300

var (
	scriptBlock = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>`)
	whitespace  = regexp.MustCompile(`\s+`)
)

// Scannable reports whether a response's Content-Type can carry an error
// message worth reporting: HTML, text, JSON, and XML, but not scripts,
// stylesheets, or binary content, where error-like strings are code.
func Scannable(contentType string) bool {
	ct := strings.ToLower(contentType)
	switch {
	case ct == "":
		return true
	case strings.Contains(ct, "javascript"), strings.Contains(ct, "ecmascript"), strings.Contains(ct, "css"):
		return false
	}
	for _, ok := range []string{"html", "text/", "json", "xml"} {
		if strings.Contains(ct, ok) {
			return true
		}
	}
	return false
}

var severityRank = map[string]int{"information": 0, "low": 1, "medium": 2, "high": 3}

// Find returns one match per platform in body: the match from the
// highest-severity rule (which tends to be the most specific, such as an
// exception class rather than a file:line reference), earliest rule first on
// ties. For HTML, script and style blocks are removed first: error-like
// strings there are code.
// javaOnlyFrame is a stack frame only Java writes: .NET frames have the
// same shape ("at Name.Space.Method(Type arg)"), but never these.
var javaOnlyFrame = regexp.MustCompile(`\((?:Native Method|Unknown Source)\)$`)

// maxMatches bounds the matches of one rule examined in a response.
const maxMatches = 50

func Find(rules []Rule, body []byte, contentType string) []Match {
	if !Scannable(contentType) {
		return nil
	}
	text := string(body)
	if strings.Contains(strings.ToLower(contentType), "html") || contentType == "" {
		text = scriptBlock.ReplaceAllString(text, " ")
	}
	var out []Match
	best := map[string]int{} // platform -> index in out
	for _, r := range rules {
		i, seen := best[r.Platform]
		if seen && severityRank[strings.ToLower(r.Severity)] <= severityRank[strings.ToLower(out[i].Rule.Severity)] {
			continue
		}
		start, end := -1, -1
		for _, loc := range r.Pattern.FindAllStringSubmatchIndex(text, maxMatches) {
			if loc[2*r.Group] >= 0 && !javaOnlyFrame.MatchString(text[loc[0]:loc[1]]) {
				start, end = loc[2*r.Group], loc[2*r.Group+1]
				break
			}
		}
		if start < 0 {
			continue
		}
		if end-start > maxText {
			end = start + maxText
			for end > start && !utf8.RuneStart(text[end]) {
				end--
			}
		}
		cs, ce := max(0, start-60), min(len(text), end+60)
		m := Match{
			Rule:    r,
			Offset:  start,
			Text:    strings.TrimSpace(whitespace.ReplaceAllString(strings.ToValidUTF8(text[start:end], ""), " ")),
			Context: strings.TrimSpace(whitespace.ReplaceAllString(strings.ToValidUTF8(text[cs:ce], ""), " ")),
		}
		if seen {
			out[i] = m
		} else {
			best[r.Platform] = len(out)
			out = append(out, m)
		}
	}
	return out
}
