// Package recon contains checks that establish the baseline view of the target.
package recon

import (
	"context"
	"fmt"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
)

func init() { engine.Register(Root{}) }

// Root fetches the target URL and publishes the response for later phases.
type Root struct{}

func (Root) Meta() engine.Meta {
	return engine.Meta{
		ID:            "recon.root",
		Name:          "Fetch target",
		Description:   "Requests the target URL and records the response for analysis by other checks.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"recon"},
		Required:      true,
	}
}

func (Root) Run(ctx context.Context, env *engine.Env) error {
	ex, err := env.HTTP.Get(ctx, env.Target.String())
	if err != nil {
		return fmt.Errorf("fetching target: %w", err)
	}
	engine.Set(env.KB, facts.Root, ex)
	return nil
}
