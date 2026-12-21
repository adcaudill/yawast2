package httpx

import (
	"bytes"
	"mime"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// Anti-forgery tokens belong to the session that served them. A form
// collected before the session was lost carries its token, and a site may
// end the session it's sent in when the token is wrong: Rails apps that
// sign out on a bad authenticity_token (OpenProject, Redmine), where each
// request with the old token, and its retry, signed out the session just
// restored, until the scan stopped signing in again and went on without
// one. So the guard remembers which session each token was served in,
// and the latest token of the current session for each field, and a form
// sent with an earlier session's token carries the current one.

// AntiForgeryField names a form's anti-forgery token field.
var AntiForgeryField = regexp.MustCompile(`(?i)^(?:_?csrf(?:_?token)?|csrfmiddlewaretoken|authenticity_token|__requestverificationtoken|_token|_?xsrf(?:_?token)?|token_csrf|_wpnonce|_?nonce|form_key|formkey|form_token|_form_token)$`)

var (
	// hiddenInput is an <input> tag; its name and value are read from it.
	hiddenInput = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	tagAttr     = regexp.MustCompile(`(?is)\b(name|value|content)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	// metaToken is Rails' (and Laravel's) <meta name="csrf-token">, and
	// csrf-param names the form field it fills.
	metaTag = regexp.MustCompile(`(?is)<meta\b[^>]*\bname\s*=\s*["']csrf-(?:token|param)["'][^>]*>`)
)

// maxTokensSeen bounds the token values remembered (Rails masks its token
// differently on every page).
const maxTokensSeen = 100000

// formTokens has its own lock: a form is sent (a sign-in again, its
// token in it) while the guard's is held.
type formTokens struct {
	mu      sync.Mutex
	gen     int               // the current session's generation
	seen    map[string]int    // a token's value: the session generation that served it
	current map[string]string // a field's name, lowercased: the current session's latest token
}

// newSession starts generation gen: the tokens of earlier sessions are
// replaced as the new session's are learned.
func (t *formTokens) newSession(gen int) {
	t.mu.Lock()
	t.gen = gen
	clear(t.current)
	t.mu.Unlock()
}

func tagAttrs(tag string) map[string]string {
	out := map[string]string{}
	for _, m := range tagAttr.FindAllStringSubmatch(tag, -1) {
		out[strings.ToLower(m[1])] = m[2] + m[3]
	}
	return out
}

// learn records the anti-forgery tokens of a page served in session
// generation gen, the current one.
func (t *formTokens) learn(body []byte, gen int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if gen != t.gen {
		return // served in an earlier session
	}
	if t.seen == nil {
		t.seen, t.current = map[string]int{}, map[string]string{}
	}
	lower := bytes.ToLower(body)
	if !bytes.Contains(lower, []byte("csrf")) && !bytes.Contains(lower, []byte("token")) && !bytes.Contains(lower, []byte("nonce")) &&
		!bytes.Contains(lower, []byte("form_key")) {
		return
	}
	note := func(name, value string) {
		if value == "" {
			return
		}
		if _, ok := t.seen[value]; !ok && len(t.seen) < maxTokensSeen {
			t.seen[value] = gen
		}
		t.current[strings.ToLower(name)] = value
	}
	for _, tag := range hiddenInput.FindAll(body, -1) {
		a := tagAttrs(string(tag))
		if AntiForgeryField.MatchString(a["name"]) {
			note(a["name"], a["value"])
		}
	}
	var param, token string
	for _, tag := range metaTag.FindAll(body, -1) {
		a := tagAttrs(string(tag))
		switch strings.ToLower(a["name"]) {
		case "csrf-param":
			param = a["content"]
		case "csrf-token":
			token = a["content"]
		}
	}
	if token != "" {
		if param == "" {
			param = "authenticity_token"
		}
		note(param, token)
	}
}

// refresh returns a form body with each anti-forgery token an earlier
// session served replaced by the current session's.
func (t *formTokens) refresh(body []byte, contentType string) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	gen := t.gen
	if len(t.current) == 0 || len(body) == 0 {
		return body
	}
	if mt, _, err := mime.ParseMediaType(contentType); err != nil || mt != "application/x-www-form-urlencoded" {
		return body
	}
	// Only the tokens change: the rest of the body is sent as it was (its
	// order, its encoding), each stale token's value swapped in place.
	pairs := strings.Split(string(body), "&")
	changed := false
	for i, pair := range pairs {
		k, v, _ := strings.Cut(pair, "=")
		name, err1 := url.QueryUnescape(k)
		value, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil || !AntiForgeryField.MatchString(name) {
			continue
		}
		if g, ok := t.seen[value]; ok && g < gen {
			if cur := t.current[strings.ToLower(name)]; cur != "" && cur != value {
				pairs[i] = k + "=" + url.QueryEscape(cur)
				changed = true
			}
		}
	}
	if !changed {
		return body
	}
	return []byte(strings.Join(pairs, "&"))
}
