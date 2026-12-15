package web

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Breach{}) }

const ruleBreach = "http.breach"

// maxBreachPages bounds the pages BREACH is tried on.
const maxBreachPages = 5

// breachSecret names a page's anti-forgery token: a hidden input's or a
// meta tag's name.
var breachSecret = regexp.MustCompile(`(?i)csrf|xsrf|authenticity|anti.?forgery|requestverification|_token$|^token$`)

// Breach finds pages open to BREACH: over HTTPS, a response compressed
// with gzip or deflate (as asked for) that holds a secret (an anti-forgery
// token at least 16 characters long) and reflects request input in the
// same body. An attacker who can send the victim's browser such requests,
// and watch the encrypted responses' sizes, guesses the secret a character
// at a time from how well each guess compresses. Each page is fetched
// again with a marker in one of its query parameters (or an added one);
// nothing else is sent.
type Breach struct{}

func (Breach) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.breach",
		Name: "BREACH (HTTP compression)",
		Description: "Fetches HTTPS pages that hold an anti-forgery token again, asking for gzip, with a marker in a query " +
			"parameter, and reports those compressed with the marker and the token in the same body.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"tls", "http"},
		Rules:         []string{ruleBreach},
	}
}

// pageSecret returns the name of a page's anti-forgery token, and its
// value, if it has one long enough to be a secret.
func pageSecret(ex *httpx.Exchange) (string, string) {
	_, forms := htmlx.ParseLinks(ex.Request.URL, ex.Body)
	for _, f := range forms {
		for _, fl := range f.Fields {
			if fl.Type == "hidden" && breachSecret.MatchString(fl.Name) && len(fl.Value) >= 16 {
				return fl.Name, fl.Value
			}
		}
	}
	if m := metaToken.FindSubmatch(ex.Body); m != nil && len(m[2]) >= 16 {
		return string(m[1]), string(m[2])
	}
	return "", ""
}

var metaToken = regexp.MustCompile(`(?i)<meta[^>]+name=["']?((?:csrf|xsrf)[\w-]*)["']?[^>]+content=["']([^"']+)`)

func (Breach) Run(ctx context.Context, env *engine.Env) error {
	if !strings.EqualFold(env.Target.Scheme, "https") {
		return nil
	}
	tried := 0
	seenPath := map[string]bool{}
	for _, ex := range pages(env) {
		if tried >= maxBreachPages || ctx.Err() != nil {
			break
		}
		u := ex.Request.URL
		if ex.Request.Method != http.MethodGet || !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Host, env.Target.Host) ||
			ex.Response.StatusCode != http.StatusOK || !isHTML(ex) || seenPath[u.Path] {
			continue
		}
		name, _ := pageSecret(ex)
		if name == "" {
			continue
		}
		seenPath[u.Path] = true
		tried++
		if f := breachPage(ctx, env, ex, name); f != nil {
			env.Emit(*f)
			return nil // one page shows it for the site
		}
	}
	return nil
}

// breachPage tries the page's own query parameters (up to three), then an
// added one, each holding a marker.
func breachPage(ctx context.Context, env *engine.Env, ex *httpx.Exchange, secretName string) *finding.Finding {
	marker := "yw" + inject.Letters(10)
	params := []string{}
	for k := range ex.Request.URL.Query() {
		if len(params) < 3 {
			params = append(params, k)
		}
	}
	params = append(params, "yw"+inject.Letters(6))
	for _, p := range params {
		u := *ex.Request.URL
		q := u.Query()
		q.Set(p, marker)
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil
		}
		// Asked for explicitly, so the response comes as the server
		// compressed it (Go decompresses only what it asked for itself).
		req.Header.Set("Accept-Encoding", "gzip, deflate")
		got, err := env.HTTP.Do(req)
		if err != nil || got.Response.StatusCode != http.StatusOK {
			continue
		}
		enc := strings.ToLower(strings.TrimSpace(got.Response.Header.Get("Content-Encoding")))
		body, ok := decompress(enc, got.Body)
		if !ok || !bytes.Contains(body, []byte(marker)) {
			continue
		}
		if !bytes.Contains(body, []byte(`name="`+secretName)) && !bytes.Contains(body, []byte(`name='`+secretName)) &&
			!bytes.Contains(body, []byte(secretName)) {
			continue
		}
		ev := got.Evidence()
		ev.Highlight = "Content-Encoding: " + enc
		ev.Data = map[string]string{"encoding": enc, "secret": secretName, "reflected_in": p,
			"how": "the page, compressed with " + enc + ", holds the anti-forgery token " + secretName +
				" and the value of the parameter " + p + " in the same body"}
		return &finding.Finding{RuleID: ruleBreach, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet, Parameter: p, ParameterIn: "query"},
			Evidence: ev}
	}
	return nil
}

// decompress undoes gzip or deflate; anything else (identity, br) isn't
// what was asked for.
func decompress(enc string, b []byte) ([]byte, bool) {
	var r io.Reader
	switch enc {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, false
		}
		r = zr
	case "deflate": // zlib-wrapped, as HTTP defines it; some send it raw
		if zr, err := zlib.NewReader(bytes.NewReader(b)); err == nil {
			r = zr
		} else {
			r = flate.NewReader(bytes.NewReader(b))
		}
	default:
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}
