package httpx

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// ErrConsumedByViewing is returned, without sending, for a GET of a page
// that said each view uses it up (Options.SpareViewLimited).
var ErrConsumedByViewing = errors.New("held: the page is used up by each view (--destructive sends it)")

var (
	// viewCountdown matches a page counting down its own views: "This
	// secret link and all content will be deleted in 30 days or 49 more
	// views" (Password Pusher), "3 views remaining", "expires after 5
	// views".
	viewCountdown = regexp.MustCompile(`(?i)\bthis\s+(?:secret|link|message|note|paste|page|file|password|push|content|url)\b[^.]{0,80}?` +
		`\b(?:expire|delete|destroy|self-destruct|burn|remove)\w*\b[^.]{0,40}?\b\d+\s+(?:more\s+)?views?\b` +
		`|\b\d+\s+(?:more\s+)?views?\s+(?:remaining|left)\b`)
	// viewOnce matches a page that is deleted once read: "This message
	// will be deleted after viewing", "burn after reading".
	viewOnce = regexp.MustCompile(`(?i)\bthis\s+(?:secret|link|message|note|paste|page|file|password|content)\b[^.]{0,60}?` +
		`\bwill\s+(?:be\s+)?(?:deleted|destroyed|removed|gone|self-destruct)\w*\s+(?:after|once|when)\s+(?:it\s+is\s+|it's\s+|you\s+)?(?:viewed|viewing|read|reading|opened|opening|view|open)\b`)
	tagOrSpace = regexp.MustCompile(`<[^>]*>|\s+`)
)

// consumed holds the paths of pages each view uses up: a one-time secret,
// a link that expires after so many views. A scan's GETs of one (each
// payload a view) burn it for whom it was for: Password Pusher's pushes, 50
// views each, were expired by 338 requests. The page that said so was the
// one view the scan takes; later GETs of its path, with any query, are
// held.
type consumed struct {
	mu    sync.Mutex
	paths map[string]bool
	order []string
}

// usedUpByViewing reports whether a page says viewing it uses it up.
func usedUpByViewing(ex *Exchange) bool {
	if ex.Response.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html") {
		return false
	}
	b := ex.Body
	if len(b) > 256<<10 {
		b = b[:256<<10]
	}
	text := tagOrSpace.ReplaceAllString(string(b), " ")
	return viewCountdown.MatchString(text) || viewOnce.MatchString(text)
}

// watchConsumed records a GET's page if viewing it uses it up.
func (c *Client) watchConsumed(ex *Exchange) {
	if !c.opts.SpareViewLimited || ex.Request.Method != http.MethodGet || !usedUpByViewing(ex) {
		return
	}
	p := ex.Request.URL.Path
	c.consumed.mu.Lock()
	defer c.consumed.mu.Unlock()
	if c.consumed.paths == nil {
		c.consumed.paths = map[string]bool{}
	}
	if !c.consumed.paths[p] {
		c.consumed.paths[p] = true
		c.consumed.order = append(c.consumed.order, p)
	}
}

// isConsumed reports whether a GET would view a page that viewing uses up.
func (c *Client) isConsumed(method, path string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	c.consumed.mu.Lock()
	defer c.consumed.mu.Unlock()
	return c.consumed.paths[path]
}

// ConsumedPages returns the paths of pages that said each view uses them
// up, in the order found: viewed once, and not again.
func (c *Client) ConsumedPages() []string {
	c.consumed.mu.Lock()
	defer c.consumed.mu.Unlock()
	return append([]string(nil), c.consumed.order...)
}
