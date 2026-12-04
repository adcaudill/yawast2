// Package facts declares the knowledge-base keys shared between checks.
// A key is the contract between the check that produces a fact and the
// checks that consume it; document which phase populates each.
package facts

import (
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

var (
	// Root is the response to the target URL. Set in PhaseRecon.
	Root = engine.NewKey[*httpx.Exchange]("http.root")

	// Pages are in-scope responses collected during discovery (crawled pages,
	// including Root, and discovered files). Appended in PhaseDiscovery.
	Pages = engine.NewKey[[]*httpx.Exchange]("http.pages")

	// Points are injection points, de-duplicated by each producer. Appended
	// in PhaseDiscovery.
	Points = engine.NewKey[[]inject.Point]("inject.points")

	// Forms are HTML forms found while crawling. Appended in PhaseDiscovery.
	Forms = engine.NewKey[[]Form]("html.forms")
)

// Form is an HTML form and the page it was found on.
type Form struct {
	Page *url.URL
	Form htmlx.Form
}
