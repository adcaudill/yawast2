package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/knownkeys"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SymfonyFragment{}) }

const ruleSymfonySecret = "http.symfony.known-secret" //nolint:gosec // a rule ID, not a credential

// SymfonyFragment checks Symfony's fragment handler (/_fragment, on where
// ESI, SSI, or hinclude fragments are used) for a URL signer keyed with an
// APP_SECRET known to be used. The handler renders whatever controller a
// signed URL names, with the arguments it gives, so whoever knows the
// secret runs code (Symfony's own controllers, or PHP functions through
// them, are enough).
//
// It asks for /_fragment unsigned: refused (403), fragments are on; not
// found, they're off and there's nothing to test. Then, with each known
// secret, it signs a fragment URL (as UriSigner does: base64 HMAC-SHA256
// of the URL) naming a controller that doesn't exist, and a wrong
// signature for the same URL as a control. The right secret gets past the
// signature check, to Symfony failing to find the controller (404 or 500,
// not 403), twice with different names, while the control is refused: no
// controller runs, and the server logs a missing controller. Validated on
// a Symfony app with fragments on (a known and a random secret) and off in
// test/labs/symfony.
type SymfonyFragment struct{}

func (SymfonyFragment) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.symfony-fragment",
		Name: "Symfony fragments signed with a known APP_SECRET",
		Description: "On PHP sites, asks for Symfony's /_fragment: when it's refused (fragments are on), signs fragment " +
			"URLs naming a controller that doesn't exist with APP_SECRETs known to be used; one that gets past the " +
			"signature check (to a missing controller, not a refusal) is the site's. No controller runs.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Needs(stack.Language, "php")},
		Intrusiveness: engine.Safe,
		Tags:          []string{"http", "symfony", "php", "rce"},
		Rules:         []string{ruleSymfonySecret},
	}
}

func (SymfonyFragment) Run(ctx context.Context, env *engine.Env) error {
	t := env.Target
	base := t.Scheme + "://" + t.Host // with the port only when it isn't the default, as Symfony sees itself
	if p := t.Port(); (t.Scheme == "http" && p == "80") || (t.Scheme == "https" && p == "443") {
		base = t.Scheme + "://" + t.Hostname()
	}
	const path = "/_fragment"
	status := func(u string) int {
		ex, err := env.HTTP.Get(ctx, u)
		if err != nil {
			return 0
		}
		return ex.Response.StatusCode
	}
	if status(base+path) != http.StatusForbidden {
		return nil // fragments off, or not Symfony
	}
	missing := func() string {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		return "_controller=yawast_missing_" + hex.EncodeToString(b)
	}
	passed := func(code int) bool { return code != 0 && code != http.StatusForbidden }
	for _, k := range knownkeys.SymfonyKeys {
		attrs := missing()
		signed := knownkeys.SymfonyFragment(base, path, attrs, k.Secret)
		if !passed(status(signed)) {
			continue
		}
		// Confirm: a wrong signature for a URL like it is refused, and the
		// secret signs another such URL that passes.
		if passed(status(knownkeys.SymfonyFragment(base, path, attrs, k.Secret+"-yawast"))) {
			return nil // the handler doesn't check signatures here: not a key finding
		}
		again := knownkeys.SymfonyFragment(base, path, missing(), k.Secret)
		ex, err := env.HTTP.Get(ctx, again)
		if err != nil || !passed(ex.Response.StatusCode) {
			continue
		}
		u, _ := url.Parse(again)
		ev := ex.Evidence()
		ev.Payload = u.RawQuery
		ev.Data = map[string]string{"key": k.Secret, "key_source": k.Source,
			"shown": "fragment URLs signed with this secret, naming a controller that doesn't exist, got past the signature check " +
				"(answered " + http.StatusText(ex.Response.StatusCode) + "); the same URL with a wrong signature was refused (403)"}
		env.Emit(finding.Finding{RuleID: ruleSymfonySecret, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: base + path, Method: http.MethodGet, Parameter: "_hash", ParameterIn: "query"},
			Evidence: ev})
		return nil
	}
	return nil
}
