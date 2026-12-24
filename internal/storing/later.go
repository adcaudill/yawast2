package storing

import (
	"context"

	"github.com/adcaudill/yawast2/internal/engine"
)

// Watch is what a check left on the site, for one more look at the site's
// pages once the scan's other tests are done: a value held for approval, or
// used by a job, isn't shown when the check that stored it looks.
type Watch struct {
	// Marks are what the values hold: a URL with one isn't fetched.
	Marks []string
	// Seen is given each page, and reports what it shows through env.
	Seen func(ctx context.Context, env *engine.Env, v Visit)
}

// Watches are filled by the checks that store values, and read by
// inject.stored-later.
var Watches = engine.NewKey[[]Watch]("storing.watches")

// LookAgain gives every watch the site's pages, as the scan's own session
// and as each other account: one search for all of them.
func LookAgain(ctx context.Context, env *engine.Env) {
	watches := engine.Slice(env.KB, Watches)
	if len(watches) == 0 {
		return
	}
	var marks []string
	for _, w := range watches {
		marks = append(marks, w.Marks...)
	}
	for _, viewer := range append([]*Viewer{nil}, Viewers(ctx, env)...) {
		opts := RevisitOptions{MaxKnown: maxMapPages, MaxNew: maxMapNew, Skip: marks, Accept: PageOrJSON, Viewer: viewer}
		if viewer != nil {
			opts.MaxKnown, opts.MaxNew = maxViewerPages, maxViewerNew
		}
		Revisit(ctx, env, nil, opts, func(v Visit) {
			for _, w := range watches {
				w.Seen(ctx, env, v)
			}
		})
	}
}
