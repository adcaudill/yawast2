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
}

func (Seed) Meta() engine.Meta {
	return engine.Meta{ID: "test.seed", Name: "seed", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (s Seed) Run(_ context.Context, env *engine.Env) error {
	engine.Append(env.KB, facts.Points, s.Points...)
	engine.Append(env.KB, facts.Forms, s.Forms...)
	return nil
}
