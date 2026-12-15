// Package inbox reads a mailbox the scan has the target send email to:
// codes to sign in, and links that confirm an address or sign in. A
// mailbox is read over IMAP or POP3, or is the scan's interactsh server's
// (addresses the scan makes, whose mail the server records). Messages are
// matched by the address they were sent to, and only those that arrived
// after a Mark count, so nothing depends on the clocks agreeing.
package inbox

import (
	"bytes"
	"errors"
	"html"
	"io"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	_ "github.com/emersion/go-message/charset" // non-UTF-8 messages
	gomail "github.com/emersion/go-message/mail"
)

// Message is an email, its text, and where it was sent.
type Message struct {
	From    string
	To      []string // To, Cc, Delivered-To, X-Original-To, and Envelope-To addresses
	Subject string
	Date    time.Time
	Text    string // the text/plain parts
	HTML    string // the text/html parts
}

// Parse reads a raw message (RFC 5322, MIME).
func Parse(raw []byte) (*Message, error) {
	r, err := gomail.CreateReader(bytes.NewReader(raw))
	if err != nil && r == nil {
		return nil, err
	}
	m := &Message{}
	h := r.Header
	if from, err := h.AddressList("From"); err == nil && len(from) > 0 {
		m.From = from[0].Address
	}
	m.Subject, _ = h.Subject()
	m.Date, _ = h.Date()
	for _, k := range []string{"To", "Cc", "Delivered-To", "X-Original-To", "Envelope-To"} {
		if list, err := h.AddressList(k); err == nil {
			for _, a := range list {
				m.To = append(m.To, strings.ToLower(a.Address))
			}
			continue
		}
		for _, v := range h.Values(k) {
			if a, err := mail.ParseAddress(v); err == nil {
				m.To = append(m.To, strings.ToLower(a.Address))
			}
		}
	}
	var text, htm strings.Builder
	for {
		p, err := r.NextPart()
		if errors.Is(err, io.EOF) || p == nil {
			break
		}
		if err != nil {
			continue
		}
		ih, ok := p.Header.(*gomail.InlineHeader)
		if !ok {
			continue // an attachment
		}
		ct, _, _ := ih.ContentType()
		b, _ := io.ReadAll(io.LimitReader(p.Body, 1<<20))
		switch ct {
		case "text/html":
			htm.Write(b)
		case "text/plain", "":
			text.Write(b)
		}
	}
	m.Text, m.HTML = text.String(), htm.String()
	return m, nil
}

// SentTo reports whether the message was sent to address (case ignored).
func (m *Message) SentTo(address string) bool {
	address = strings.ToLower(strings.TrimSpace(address))
	for _, a := range m.To {
		if a == address {
			return true
		}
	}
	return false
}

var (
	tagRe   = regexp.MustCompile(`(?s)<(script|style)[^>]*>.*?</(script|style)>|<[^>]+>`)
	spaceRe = regexp.MustCompile(`[ \t\r\f\v]+`)
)

// Plain returns the message's text: its text part, or its HTML part with
// the tags taken out.
func (m *Message) Plain() string {
	if strings.TrimSpace(m.Text) != "" {
		return m.Text
	}
	s := strings.NewReplacer("<br>", "\n", "<br/>", "\n", "<br />", "\n", "</p>", "\n", "</div>", "\n", "</tr>", "\n",
		"</td>", " ", "</h1>", "\n", "</h2>", "\n").Replace(m.HTML)
	s = html.UnescapeString(tagRe.ReplaceAllString(s, " "))
	return spaceRe.ReplaceAllString(s, " ")
}

var (
	// codeWords are words a code's line or subject says it is one with.
	codeWords = regexp.MustCompile(`(?i)\b(code|codes|verification|verify|one[- ]time|otp|passcode|pin|security|sign[- ]?in|log[- ]?in|confirm|token|2fa|two[- ]factor|authenticat)`)
	// digitsRe is a run of 4 to 8 digits, possibly grouped by a space or a
	// hyphen (123 456, 123-456), standing alone.
	digitsRe = regexp.MustCompile(`(?:^|[^\w$.:/,-])(\d{3,4}[ -]\d{3,4}|\d{4,8})(?:$|[^\w%.:/,-]|\.(?:\s|$))`)
	// alnumRe is a code of letters and digits, 6 to 10 long, in capitals.
	alnumRe = regexp.MustCompile(`\b([A-Z0-9]{6,10})\b`)
	yearRe  = regexp.MustCompile(`^(19|20)\d\d$`)
	// labelledCode is the value after "code:" (or "token:", "PIN:"): 4 to
	// 12 letters and digits, alone at the end of the line or before a
	// space.
	labelledCode = regexp.MustCompile(`(?i)\b(?:code|token|pin|passcode)\s*:\s*([A-Za-z0-9]{4,12})(?:\s|$|\.\s|\.$)`)
)

// Code returns the one-time code the message carries: a run of 4 to 8
// digits (or a 6 to 10 character code of capitals and digits with both),
// on a line, or in a subject, that says it's a code; failing that, the
// only 6-digit number in it. "" when there isn't one, or it's ambiguous.
func (m *Message) Code() string {
	type cand struct {
		code  string
		score int
	}
	var cands []cand
	add := func(line string, base int) {
		near := codeWords.MatchString(line)
		for _, g := range digitsRe.FindAllStringSubmatch(line, -1) {
			c := strings.NewReplacer(" ", "", "-", "").Replace(g[1])
			if yearRe.MatchString(c) || len(c) < 4 || len(c) > 8 {
				continue
			}
			s := base
			if near {
				s += 10
			}
			if len(c) == 6 {
				s += 3
			}
			cands = append(cands, cand{c, s})
		}
		if near {
			for _, g := range alnumRe.FindAllStringSubmatch(line, -1) {
				c := g[1]
				if strings.ContainsAny(c, "0123456789") && strings.ContainsAny(c, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
					cands = append(cands, cand{c, base + 8})
				}
			}
			// A code the line names, after a colon, in letters of either
			// case and digits (Nextcloud's "Verification code: pCgypdPW6d").
			// Letters with a digit, or of both cases (Nextcloud's codes may
			// have no digit: "pCgypdPWxk"); not a word ("Code: hello").
			if g := labelledCode.FindStringSubmatch(line); g != nil &&
				((strings.ContainsAny(g[1], "0123456789") && strings.ContainsAny(g[1], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")) ||
					(len(g[1]) >= 6 && strings.ToLower(g[1]) != g[1] && strings.ToUpper(g[1]) != g[1])) {
				cands = append(cands, cand{g[1], base + 12})
			}
		}
	}
	add(m.Subject, 2)
	for _, line := range strings.Split(m.Plain(), "\n") {
		add(line, 0)
	}
	if len(cands) == 0 {
		return ""
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].score > cands[j].score })
	best := cands[0]
	// Two different codes as good as each other: ambiguous.
	for _, c := range cands[1:] {
		if c.score == best.score && c.code != best.code {
			return ""
		}
		if c.score < best.score {
			break
		}
	}
	if best.score < 10 {
		// Nothing says it's a code: only a lone 6-digit number counts.
		sixes := map[string]bool{}
		for _, c := range cands {
			if len(c.code) == 6 {
				sixes[c.code] = true
			}
		}
		if len(sixes) != 1 || len(best.code) != 6 {
			return ""
		}
	}
	return best.code
}

var (
	hrefRe    = regexp.MustCompile(`(?i)href\s*=\s*["']([^"']+)["']`)
	urlRe     = regexp.MustCompile(`https?://[^\s<>"'\)\]]+`)
	linkWords = regexp.MustCompile(`(?i)verif|confirm|activat|magic|sign[-_ ]?in|log[-_ ]?in|auth|token|reset|validate|invite|session`)
	notLinks  = regexp.MustCompile(`(?i)unsubscribe|optout|opt-out|privacy|terms|preferences|\.(png|jpe?g|gif|svg|css|js|ico)(\?|$)`)
)

// Links returns the message's links to host (or its subdomains), those
// that look like they confirm or sign in first; not unsubscribe or
// privacy links, nor images.
func (m *Message) Links(host string) []string {
	host = strings.ToLower(host)
	seen := map[string]bool{}
	var pref, rest []string
	consider := func(raw string) {
		raw = strings.TrimRight(html.UnescapeString(strings.TrimSpace(raw)), ".,;")
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || seen[raw] || notLinks.MatchString(raw) {
			return
		}
		h := strings.ToLower(u.Hostname())
		if h != host && !strings.HasSuffix(h, "."+host) {
			return
		}
		seen[raw] = true
		if linkWords.MatchString(raw) {
			pref = append(pref, raw)
		} else {
			rest = append(rest, raw)
		}
	}
	for _, g := range hrefRe.FindAllStringSubmatch(m.HTML, -1) {
		consider(g[1])
	}
	for _, s := range []string{m.Text, m.HTML} {
		for _, u := range urlRe.FindAllString(s, -1) {
			consider(u)
		}
	}
	return append(pref, rest...)
}
