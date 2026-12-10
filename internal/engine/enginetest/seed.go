package enginetest

import (
	"context"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
)

// Seed is a check that publishes fixed injection points and forms, so
// active checks can be tested without crawling.
type Seed struct {
	Points []inject.Point
	Forms  []facts.Form
	// Session, if set, is the signed-in session (facts.Session).
	Session *facts.SessionInfo
}

func (Seed) Meta() engine.Meta {
	return engine.Meta{ID: "test.seed", Name: "seed", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (s Seed) Run(_ context.Context, env *engine.Env) error {
	engine.Append(env.KB, facts.Points, s.Points...)
	engine.Append(env.KB, facts.Forms, s.Forms...)
	if s.Session != nil {
		engine.Set(env.KB, facts.Session, *s.Session)
	}
	return nil
}
