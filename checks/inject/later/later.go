// Package later looks once more, at the end of the scan, for what the
// checks that store values left on the site.
package later

import (
	"context"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/storing"
)

func init() { engine.Register(Stored{}) }

// Stored fetches the site's pages once more after every other check that
// sends anything: a comment held for approval, or a report made by a job,
// shows a stored value long after it was stored. The checks that stored
// the values judge the pages (storing.Watch).
type Stored struct{}

// Meta describes the check.
func (Stored) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.stored-later",
		Name: "Stored values shown later",
		Description: "Fetches the site's pages once more at the end of the scan, as each of the scan's accounts, for " +
			"stored cross-site scripting and second-order SQL injection that show only some time after the value was stored.",
		Phase:         engine.PhaseLoad,
		After:         []string{"inject.redos"},
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"injection", "stored"},
		Rules:         []string{"inject.xss.stored", "inject.sqli.second-order"},
	}
}

// Run looks again.
func (Stored) Run(ctx context.Context, env *engine.Env) error {
	storing.LookAgain(ctx, env)
	return ctx.Err()
}
