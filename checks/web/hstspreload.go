package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(HSTSPreload{}) }

const ruleHSTSNotPreloaded = "http.hsts.not-preloaded"

// hstsPreloadAPI is the HSTS preload list's status API; tests replace it.
var hstsPreloadAPI = "https://hstspreload.org/api/v2/status?domain="

// HSTSPreload asks hstspreload.org whether the target's domain is on the
// HSTS preload list (yawast-ng's check_hsts_preload): browsers then use
// HTTPS for it before the first visit. Off by default, since it sends the
// domain to a third party.
type HSTSPreload struct{}

func (HSTSPreload) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.hsts.preload",
		Name: "HSTS preload status",
		Description: "Asks hstspreload.org whether the domain is on the browsers' HSTS preload list " +
			"(sends the domain to hstspreload.org; off by default).",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		OptIn:         true,
		Tags:          []string{"headers", "tls"},
		Observes:      []string{"hsts.preload"},
		Rules:         []string{ruleHSTSNotPreloaded},
	}
}

func (HSTSPreload) Run(ctx context.Context, env *engine.Env) error {
	domain, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(env.Target.Hostname()))
	if err != nil {
		return nil // an address, or a name with no registrable domain
	}
	ex, err := env.HTTP.Get(ctx, hstsPreloadAPI+url.QueryEscape(domain))
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		env.Note("hstspreload.org didn't answer; the preload status is unknown")
		return nil
	}
	var st struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if json.Unmarshal(ex.Body, &st) != nil || st.Status == "" {
		env.Note("hstspreload.org's answer couldn't be read; the preload status is unknown")
		return nil
	}
	env.Observe(finding.Observation{Kind: "hsts.preload", Subject: domain, Value: st.Status,
		Data: map[string]string{"source": "hstspreload.org"}})
	if st.Status != "preloaded" && st.Status != "pending" && strings.EqualFold(env.Target.Scheme, "https") {
		env.Emit(finding.Finding{RuleID: ruleHSTSNotPreloaded, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: env.Target.String()}, Key: domain,
			Evidence: finding.Evidence{Data: map[string]string{"domain": domain, "status": st.Status, "source": "hstspreload.org"}}})
	}
	return nil
}
