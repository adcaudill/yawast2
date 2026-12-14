package ssh

import (
	"context"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Software{}) }

const ruleOutdated = "software.outdated"

// versionProducts maps the products the server check names to the
// current-version data's keys.
var versionProducts = map[string]string{"openssh": "openssh", "dropbear": "dropbear"}

// Software reports an SSH server older than its latest release (OpenSSH
// and Dropbear maintain only the latest). A distribution's build (a banner
// comment) is tentative: it often carries backported fixes.
type Software struct{}

func (Software) Meta() engine.Meta {
	return engine.Meta{
		ID:            "ssh.software",
		Name:          "Outdated SSH server",
		Description:   "Compares the server's OpenSSH or Dropbear version with the latest release.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"ssh"},
		Rules:         []string{ruleOutdated},
	}
}

func (Software) Run(_ context.Context, env *engine.Env) error {
	s, ok := engine.Get(env.KB, serverFact)
	db := env.Settings.Versions
	if !ok || db == nil {
		return nil
	}
	b := s.Banner
	key, known := versionProducts[b.Product]
	if !known || b.Version == "" {
		return nil
	}
	res := db.Check(key, b.Version)
	if res.Status != versions.Outdated && res.Status != versions.Unsupported {
		return nil
	}
	conf := finding.ConfidenceFirm
	data := map[string]string{"product": b.Product, "version": b.Version, "latest": res.Latest, "source": "SSH banner",
		"reason": res.Reason}
	if b.Comments != "" {
		conf = finding.ConfidenceTentative
		data["distro"] = b.Comments
		data["note"] = "distribution packages often include backported security fixes; verify against the vendor's advisories"
	}
	env.Emit(finding.Finding{RuleID: ruleOutdated, Title: "Outdated Software: " + b.Product + " " + b.Version, Confidence: conf,
		Location: location(env), Key: key + "@" + b.Version, Evidence: finding.Evidence{Highlight: b.Raw, Data: data}})
	return nil
}
