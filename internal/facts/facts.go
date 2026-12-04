// Package facts declares the knowledge-base keys shared between checks.
// A key is the contract between the check that produces a fact and the
// checks that consume it; document which phase populates each.
package facts

import (
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

var (
	// Root is the response to the target URL. Set in PhaseRecon.
	Root = engine.NewKey[*httpx.Exchange]("http.root")

	// Pages are in-scope responses collected while crawling, including Root.
	// Set in PhaseDiscovery.
	Pages = engine.NewKey[[]*httpx.Exchange]("http.pages")

	// Points are de-duplicated injection points. Set in PhaseDiscovery.
	Points = engine.NewKey[[]inject.Point]("inject.points")
)
