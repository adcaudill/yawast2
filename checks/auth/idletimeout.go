package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleIdleTimeout = "auth.session.idle-timeout"

// idleMargin is added to --idle-timeout before checking, so a timeout of
// exactly that length has passed.
const idleMargin = 30 * time.Second

func init() { engine.Register(IdleTimeout{}) }

// IdleTimeout (opt-in: it makes the scan take at least --idle-timeout)
// signs in with a session of its own, leaves it unused for --idle-timeout
// (15 minutes by default, the common requirement for federal systems), and
// checks whether it still works: a session that outlives inactivity is
// open to whoever finds the unattended browser or a copy of its cookie
// (NIST SP 800-53 AC-12, SC-10; OWASP ASVS V7.3.1).
type IdleTimeout struct{}

func (IdleTimeout) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.idle-timeout",
		Name: "Session idle timeout",
		Description: "Signs in with a session of its own, leaves it unused for --idle-timeout (15 minutes by default), " +
			"and reports it if it still works. Opt-in: the scan takes at least that long.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Safe,
		OptIn:         true,
		Tags:          []string{"auth", "session"},
		Rules:         []string{ruleIdleTimeout},
	}
}

func (IdleTimeout) Run(ctx context.Context, env *engine.Env) error {
	acct := env.Settings.Auth.Primary()
	if acct == nil {
		env.Note("the idle session test needs an account to sign in as (--config, or --login-user)")
		return nil
	}
	if _, ok := engine.Get(env.KB, facts.Session); !ok {
		return nil // signing in failed; auth.login says why
	}
	idle := env.Settings.IdleTimeout
	if idle <= 0 {
		idle = 15 * time.Minute
	}
	// A session of its own: the scan's other checks use, and end, theirs.
	in, problem := signInAccount(ctx, env, acct, signInApart)
	if problem != "" {
		env.Note("the idle session test couldn't sign in (" + problem + ")")
		return nil
	}
	o := findOracle(ctx, env, in)
	if o == nil {
		env.Note("the idle session test found no page that shows whether a request is signed in (set --login-check-url)")
		return nil
	}
	wait := idle + idleMargin
	env.Log.Info("waiting with an unused session, to see whether it ends", "for", wait.Round(time.Second))
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(wait):
	}
	ex, err := o.get(ctx, env, in.session)
	if err != nil {
		return nil
	}
	if !o.isSignedIn(ex) {
		env.Note(fmt.Sprintf("the session ended after %s unused", wait.Round(time.Second)))
		return nil
	}
	ev := ex.Evidence()
	ev.Data = map[string]string{"idle": wait.Round(time.Second).String(), "checked_at": o.url,
		"how": "a session of the scan's own, signed in and then left unused, was still signed in"}
	env.Emit(finding.Finding{RuleID: ruleIdleTimeout, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: o.url, Method: "GET"}, Evidence: ev})
	return nil
}
