package web

import (
	"bytes"
	"context"
	htmlstd "html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/html"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(RedirectBody{}) }

const ruleRedirectPage = "http.redirect.page"

// RedirectBody finds redirects that carry a whole page: the application
// rendered the page, then sent a redirect with it as the body, instead of
// stopping (execution after redirect). A browser follows the redirect and
// never shows the body, but anyone reading the response gets the page.
// Where the redirect goes to a sign-in page, it's an access check that
// redirects without stopping, and the page is what it was meant to protect
// (firm); elsewhere, tentative.
//
// It reads the redirects the scan received, from every check: a
// redirect's own text ("Redirecting to /login", Apache's "The document has
// moved here", IIS's "Object moved") is short, so only bodies of more than
// a kilobyte with a page's worth of text, a form with inputs, or many
// links count. No requests of its own.
type RedirectBody struct{}

func (RedirectBody) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.redirect-body",
		Name: "Redirects that carry a page",
		Description: "Finds redirects whose body is a whole page (execution after redirect): firm where the redirect " +
			"goes to a sign-in page, as a missing stop after an access check. No requests of its own.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"access-control", "disclosure"},
		Rules:         []string{ruleRedirectPage},
	}
}

// Thresholds for a body that is a page, not a redirect's own text.
const (
	redirectPageText  = 400 // visible characters
	redirectPageLinks = 10
)

// signInPath is a redirect target that asks the visitor to sign in.
var signInPath = regexp.MustCompile(`(?i)(?:^|[/_.-])(?:log-?in|sign-?in|auth(?:enticate)?|sso|cas|session/new|users/sign_in)(?:$|[/_.?-])`)

func (RedirectBody) Run(_ context.Context, env *engine.Env) error {
	var sources []*httpx.Exchange
	seen := map[string]bool{}
	add := func(ex *httpx.Exchange) {
		st := ex.Response.StatusCode
		key := ex.Request.Method + " " + ex.Request.URL.Scheme + "://" + ex.Request.URL.Host + ex.Request.URL.Path
		if st >= 300 && st <= 399 && !seen[key] {
			seen[key] = true
			sources = append(sources, ex)
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		add(ex)
	}
	if env.HTTP != nil {
		rs := env.HTTP.Redirects()
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Request.URL.String() < rs[j].Request.URL.String() })
		for _, ex := range rs {
			add(ex)
		}
	}
	for _, ex := range sources {
		loc := ex.Response.Header.Get("Location")
		if loc == "" || len(ex.Body) < 1024 {
			continue
		}
		target := loc
		if u, err := ex.Request.URL.Parse(loc); err == nil {
			target = u.String()
		}
		// The redirect's own text names where it goes: a long URL (a search
		// with its filters, in Laravel's "Redirecting to ...") is no page.
		body := ex.Body
		for _, t := range []string{target, loc} {
			for _, enc := range []string{t, htmlstd.EscapeString(t), strings.ReplaceAll(htmlstd.EscapeString(t), "&#34;", "&quot;")} {
				body = bytes.ReplaceAll(body, []byte(enc), nil)
			}
		}
		pg := pageIn(body)
		if !pg.isPage() {
			continue
		}
		conf, why := finding.ConfidenceTentative, "the body is a page a browser never shows"
		if toSignIn(ex.Request.URL, target) {
			conf, why = finding.ConfidenceFirm, "redirected to sign in, with the page that was meant to be protected as the body"
		}
		ev := ex.Evidence()
		if pg.title != "" && bytes.Contains(ex.Body, []byte(pg.title)) {
			ev.Highlight = pg.title
		}
		ev.Data = map[string]string{
			"location":   target,
			"body_bytes": strconv.Itoa(len(ex.Body)),
			"text_chars": strconv.Itoa(pg.text),
			"forms":      strconv.Itoa(pg.forms),
			"links":      strconv.Itoa(pg.links),
			"why":        why,
			"text":       pg.sample,
		}
		if pg.title != "" {
			ev.Data["title"] = pg.title
		}
		env.Emit(finding.Finding{
			RuleID: ruleRedirectPage, Confidence: conf,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method},
			Evidence: ev,
		})
	}
	return nil
}

// toSignIn reports whether a redirect from u goes to a sign-in page (and
// isn't a sign-in page's own redirect).
func toSignIn(u *url.URL, target string) bool {
	t, err := url.Parse(target)
	if err != nil {
		return false
	}
	return signInPath.MatchString(t.Path) && !signInPath.MatchString(u.Path)
}

// pageSummary is what a body holds, as a page.
type pageSummary struct {
	text, links, forms, inputs int
	title, sample              string
}

// isPage reports whether a body is a page, not a redirect's own text.
func (p pageSummary) isPage() bool {
	return p.text >= redirectPageText || (p.forms > 0 && p.inputs > 0) || p.links >= redirectPageLinks
}

// pageIn counts a body's visible text (outside scripts and styles), links,
// forms, and visible inputs.
func pageIn(body []byte) pageSummary {
	var p pageSummary
	var text strings.Builder
	z := html.NewTokenizer(bytes.NewReader(body))
	skip, inTitle := 0, false
	for {
		switch z.Next() {
		case html.ErrorToken:
			p.text = len([]rune(text.String()))
			p.sample = sampleText(text.String())
			return p
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			switch string(name) {
			case "script", "style", "noscript", "template":
				skip++
			case "title":
				inTitle = true
			case "a":
				for hasAttr {
					var k []byte
					k, _, hasAttr = z.TagAttr()
					if string(k) == "href" {
						p.links++
					}
				}
			case "form":
				p.forms++
			case "input", "textarea", "select":
				hidden := false
				for hasAttr {
					var k, v []byte
					k, v, hasAttr = z.TagAttr()
					hidden = hidden || (string(k) == "type" && strings.EqualFold(string(v), "hidden"))
				}
				if !hidden {
					p.inputs++
				}
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "script", "style", "noscript", "template":
				if skip > 0 {
					skip--
				}
			case "title":
				inTitle = false
			}
		case html.TextToken:
			if skip > 0 {
				continue
			}
			t := strings.Join(strings.Fields(html.UnescapeString(string(z.Text()))), " ")
			if t == "" {
				continue
			}
			if inTitle {
				p.title = t
				continue
			}
			if text.Len() > 0 {
				text.WriteByte(' ')
			}
			text.WriteString(t)
		}
	}
}

// sampleText is the start of a page's text, for the evidence.
func sampleText(s string) string {
	r := []rune(s)
	if len(r) > 120 {
		return string(r[:120])
	}
	return s
}
