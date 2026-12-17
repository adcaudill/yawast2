// Package recon contains checks that establish the baseline view of the target.
package recon

import (
	"context"
	"fmt"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/grpcx"
	"github.com/adcaudill/yawast2/internal/httpx"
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
	if httpx.HTTP2Only(err) && env.Target.Scheme == "http" {
		// A server that speaks only HTTP/2 in the clear (gRPC): every
		// request to it is sent so.
		env.HTTP.PreferHTTP2(env.Target.Host)
		env.Note("the target speaks only HTTP/2 in the clear (h2c, as gRPC servers do); every request to it is sent so")
		ex, err = env.HTTP.Get(ctx, env.Target.String())
	}
	if err != nil {
		// A gRPC server refuses a GET (a reset stream, or HTTP 415): its
		// answer to a gRPC call is the target's response.
		if _, r, perr := grpcx.Probe(ctx, env.HTTP, env.Target); perr == nil {
			env.Note("the target is a gRPC server; http.grpc tests it")
			ex, err = r.Exchange, nil
		}
	}
	if err != nil {
		if m := err.Error(); strings.Contains(m, "tls: certificate required") || strings.Contains(m, "tls: bad certificate") ||
			strings.Contains(m, "tls: unknown certificate") {
			return fmt.Errorf("fetching target: %w (the server wants a TLS client certificate: --client-cert)", err)
		}
		return fmt.Errorf("fetching target: %w", err)
	}
	engine.Set(env.KB, facts.Root, ex)
	return nil
}
