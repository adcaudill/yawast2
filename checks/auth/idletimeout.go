package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleIdleTimeout = "auth.session.idle-timeout"

// idleMargin is added to --idle-timeout before checking, so a timeout of
// exactly that length has passed.
var idleMargin = 30 * time.Second // less in tests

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

// Apart: the session it leaves unused is one of its own.
func (IdleTimeout) Apart(*engine.Env) bool { return true }

func (IdleTimeout) Run(ctx context.Context, env *engine.Env) error {
	acct := env.Settings.Auth.Primary()
	if acct == nil {
		env.Note("the idle session test needs an account to sign in as (--config, or --login-user)")
		return nil
	}
	if _, ok := engine.Get(env.KB, facts.Session); !ok {
		return nil // signing in failed; auth.login says why
	}
	timeout := env.Settings.IdleTimeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	wait := timeout + idleMargin
	// Beside checks that attack the site as the same account, any of which
	// may end the session: one still there says the same, but anything else
	// is tried again when they're done.
	beside := !env.Last()
	why := leaveUnused(ctx, env, acct, wait)
	if why != "" && beside {
		env.Log.Debug("the idle session test is tried again after the other checks", "why", why)
		env.AwaitLast(ctx)
		why = leaveUnused(ctx, env, acct, wait)
	}
	if why != "" && ctx.Err() == nil {
		env.Note(why)
	}
	return nil
}

// leaveUnused signs in, leaves the session unused for wait, and reports it
// if it's still signed in; otherwise it returns what happened.
func leaveUnused(ctx context.Context, env *engine.Env, acct *auth.Account, wait time.Duration) string {
	// A session of its own: the scan's other checks use, and end, theirs.
	in, problem := signInAccount(ctx, env, acct, signInApart)
	if problem != "" {
		return "the idle session test couldn't sign in (" + problem + ")"
	}
	o := findOracle(ctx, env, in)
	if o == nil {
		return "the idle session test found no page that shows whether a request is signed in (set --login-check-url)"
	}
	env.Log.Info("waiting with an unused session, to see whether it ends", "for", wait.Round(time.Second))
	if env.Rest(ctx, wait, "the session test's idle time") != nil {
		return "the idle session test was interrupted"
	}
	ex, err := o.get(ctx, env, in.session)
	if err != nil {
		return "the idle session test got no answer after its wait (" + err.Error() + ")"
	}
	if !o.isSignedIn(ex) {
		return fmt.Sprintf("the session ended after %s unused", wait.Round(time.Second))
	}
	ev := ex.Evidence()
	ev.Data = map[string]string{"idle": wait.Round(time.Second).String(), "checked_at": o.url,
		"how": "a session of the scan's own, signed in and then left unused, was still signed in"}
	env.Emit(finding.Finding{RuleID: ruleIdleTimeout, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: o.url, Method: "GET"}, Evidence: ev})
	return ""
}
