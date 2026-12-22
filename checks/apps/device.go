package apps

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Helpers for the checks of routers, NAS and other devices, whose command
// injections mostly show nothing of the command's output: a delay does.

// sleptFor sends a request whose injected command sleeps for secs seconds
// (0 for a control) through inject.ConfirmDelay's several delays and
// controls. It returns the timings and the first delayed exchange, or nils
// when the answer doesn't follow the delay asked for.
func sleptFor(ctx context.Context, env *engine.Env, send func(ctx context.Context, secs int) (*http.Request, error)) (*inject.DelayResult, *httpx.Exchange) {
	var first *httpx.Exchange
	res, ok, err := inject.ConfirmDelay(ctx, env.Settings.TimeDelay, func(ctx context.Context, secs int) (time.Duration, error) {
		req, err := send(ctx, secs)
		if err != nil {
			return 0, err
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return 0, err
		}
		if secs > 0 && first == nil {
			first = ex
		}
		return ex.Duration, nil
	})
	if err != nil || !ok || first == nil {
		return nil, nil
	}
	return res, first
}

// emitSlept reports a command injection shown by sleptFor. where names what
// carried the command ("the SOAPAction header").
func emitSlept(env *engine.Env, rule, where, payload string, loc finding.Location, res *inject.DelayResult, ex *httpx.Exchange, data map[string]string) {
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Data = map[string]string{"timings": fmt.Sprint(res.Observed),
		"shown": fmt.Sprintf("%s, with a sleep in it, delayed the answer as asked (%v, with controls and the delay "+
			"doubled): the device ran it as a command. Nothing but sleep ran", where, res.Observed)}
	for k, v := range data {
		ev.Data[k] = v
	}
	env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceFirm, Location: loc, Evidence: ev})
}

// pageHeader returns the first submatch of re in a collected page's header.
func pageHeader(env *engine.Env, name string, re *regexp.Regexp) (string, bool) {
	for _, ex := range pages(env) {
		if m := re.FindStringSubmatch(ex.Response.Header.Get(name)); m != nil {
			return m[1], true
		}
	}
	return "", false
}
