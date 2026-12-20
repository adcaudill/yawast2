package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ActiveMQFileserver{}) }

const ruleActiveMQFileserver = "app.activemq.cve-2016-3088"

// ActiveMQFileserver checks Apache ActiveMQ's web console for its
// fileserver application (CVE-2016-3088, before 5.14.0): /fileserver/
// stores what anyone PUTs, unauthenticated, and its MOVE takes the file
// anywhere on the server's disk (into the console's web root as a JSP, or
// over a cron file), so anyone runs code as ActiveMQ. Exploited widely.
//
// On ActiveMQ's console, it PUTs /fileserver/yawast-<random>.txt holding a
// random marker, reads it back, and deletes it: the marker served is the
// finding. Nothing is moved. A file is written, so it runs at --level
// intrusive.
type ActiveMQFileserver struct{}

func (ActiveMQFileserver) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.activemq-fileserver",
		Name: "Apache ActiveMQ fileserver upload (CVE-2016-3088)",
		Description: "On ActiveMQ's console, PUTs /fileserver/ a text file holding a random marker, reads it back, and deletes " +
			"it: the marker served means anyone stores files the fileserver's MOVE places anywhere on disk.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"apps", "activemq", "java", "upload", "rce"},
		Rules:         []string{ruleActiveMQFileserver},
	}
}

func (ActiveMQFileserver) Run(ctx context.Context, env *engine.Env) error {
	root, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/"}).String())
	if err != nil || !bytes.Contains(root.Body, []byte("<title>Apache ActiveMQ")) {
		return nil
	}
	name := "yawast-" + strings.ToLower(inject.Token(10)) + ".txt"
	marker := "yawast-" + inject.Token(16)
	file := env.Target.ResolveReference(&url.URL{Path: "/fileserver/" + name}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, file, strings.NewReader(marker))
	if err != nil {
		return nil
	}
	put, err := env.HTTP.Do(req)
	if err != nil || put.Response.StatusCode >= 300 {
		return nil
	}
	got, err := env.HTTP.Get(ctx, file)
	defer func() {
		if del, derr := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodDelete, file, nil); derr == nil {
			_, _ = env.HTTP.Do(del)
		}
	}()
	if err != nil || got.Response.StatusCode != http.StatusOK || !bytes.Contains(got.Body, []byte(marker)) {
		return nil
	}
	ev := put.Evidence()
	ev.Payload = "PUT /fileserver/" + name + " holding " + marker
	ev.Highlight = marker
	ev.Data = map[string]string{"file": file, "deleted": "true",
		"shown": "the fileserver stored a file yawast PUT without credentials and served it back (it was deleted): its MOVE " +
			"places such a file anywhere on the server's disk"}
	env.Emit(finding.Finding{RuleID: ruleActiveMQFileserver, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: file, Method: http.MethodPut}, Evidence: ev})
	return nil
}
