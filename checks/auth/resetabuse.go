package auth

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	ruleResetRace      = "auth.password-reset.token-race"
	ruleResetRateLimit = "auth.password-reset.no-rate-limit"
)

// resetRaceCopies is how many copies of one reset link's submission go at
// once. Few: each password set has to be tried to find the account's.
var resetRaceCopies = 5

// resetBurst is how many reset emails are asked for, one after the other,
// to see whether the site limits them.
var resetBurst = 10

// refusedWords are what a page says when a reset link no longer works.
var refusedWords = regexp.MustCompile(`(?i)invalid|expired|already (been )?used|no longer valid|not valid|isn't valid|is not valid|` +
	`(link|token) (has )?expired|try again|request a new`)

// testRace finds how the site answers a reset link's new password when it
// takes it, and when the link is used: a fresh link's submission is held
// in the browser and sent alone (then the account signs in with its
// password, or the test stops), and again. With another fresh link, held
// the same way, resetRaceCopies copies are sent at once, each with a
// password of its own: more than one answered as the one alone was is the
// link used more than once (auth.password-reset.token-race), where one at
// a time it's used once. The account's password is then found among those
// set, latest answered first.
func (r *resetter) testRace(ctx context.Context) {
	if _, coded := r.acct.TOTPKey(); coded {
		return // setting the password asks for the code too
	}
	// What a password set looks like, and a used link.
	cal, problem := r.request(ctx, nil, nil, r.in.Timeout())
	if problem != "" || cal.link == "" {
		r.env.Note("reset links used at once not tested: " + firstNonEmpty(problem, "the reset email had no link"))
		return
	}
	calSend, ok := r.holdLink(ctx, cal.link)
	if !ok {
		return
	}
	first, second := resetPassword(r.acct), resetPassword(r.acct)
	r.env.HTTP.AddSecrets(first, second)
	set, err1 := calSend(ctx, first)
	used, err2 := calSend(ctx, second)
	if err1 != nil || err2 != nil {
		return
	}
	if !r.findPassword(ctx, []string{first, second, r.acct.Form.Password.Value()}) {
		r.env.Note("reset links used at once not tested: after a reset link's new password was sent, the account signed in with none of the passwords tried")
		return
	}
	setShape, usedShape := resetShape(set), resetShape(used)
	if r.acct.Form.Password.Value() != first {
		r.env.Note("reset links used at once not tested: a reset link's new password, sent twice in a row, was set the second time too")
		return
	}
	if setShape == usedShape {
		r.env.Note("reset links used at once not tested: the site's answer to a password set by a reset link (" + setShape +
			") can't be told from its answer to a used link (" + usedShape + ")")
		return
	}

	beside := !r.env.Last()
	if !r.raceOnce(ctx, setShape, usedShape) && beside {
		// Requests sent at once say little when a busy server takes them
		// in turn: again when the checks that attack the site are done.
		r.again = func() {
			r.env.AwaitLast(ctx)
			r.raceOnce(ctx, setShape, usedShape)
		}
	}
}

// raceOnce sends one fresh link's submission resetRaceCopies times at
// once, and reports whether more than one was taken.
func (r *resetter) raceOnce(ctx context.Context, setShape, usedShape string) bool {
	fresh, problem := r.request(ctx, nil, nil, r.in.Timeout())
	if problem != "" || fresh.link == "" {
		return false
	}
	send, ok := r.holdLink(ctx, fresh.link)
	if !ok {
		return false
	}
	pws := make([]string, resetRaceCopies)
	for i := range pws {
		pws[i] = resetPassword(r.acct)
		r.env.HTTP.AddSecrets(pws[i])
	}
	answers := make([]*httpx.Exchange, len(pws))
	at := make([]time.Time, len(pws))
	tctx, n, err := r.env.HTTP.Together(ctx, len(pws))
	if err != nil || n < 2 {
		return false
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			answers[i], _ = send(tctx, pws[i])
			at[i] = time.Now()
		}()
	}
	close(start)
	wg.Wait()
	var took []int
	for i, ex := range answers[:n] {
		if ex != nil && resetShape(ex) == setShape {
			took = append(took, i)
		}
	}
	// The account's password now: the last of those that took, most
	// likely; then the others; then the one before.
	slices.SortFunc(took, func(a, b int) int { return at[b].Compare(at[a]) })
	order := make([]string, 0, n+1)
	for _, i := range took {
		order = append(order, pws[i])
	}
	for i := range n {
		if !slices.Contains(took, i) {
			order = append(order, pws[i])
		}
	}
	order = append(order, r.acct.Form.Password.Value())
	if !r.findPassword(ctx, order) {
		r.env.Note("after reset link submissions sent at once, none of the passwords they set signed " + r.acct.Name + " in")
		return false
	}
	if len(took) < 2 {
		return false
	}
	ev := answers[took[0]].Evidence()
	ev.Data = map[string]string{"email": r.email, "sent_together": strconv.Itoa(n), "accepted": strconv.Itoa(len(took)),
		"set_answer": setShape, "used_answer": usedShape,
		"how": fmt.Sprintf("%d copies of one reset link's new-password submission, sent at once, were %d answered as a "+
			"password set by a link (%s), where another link sent twice in a row was answered so once, then as used (%s)",
			n, len(took), setShape, usedShape)}
	r.env.Emit(finding.Finding{RuleID: ruleResetRace, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: answers[took[0]].Request.URL.String(), Method: answers[took[0]].Request.Method}, Evidence: ev})
	return true
}

// holdLink holds a reset link's new-password submission, and returns a
// function that sends it with another password.
func (r *resetter) holdLink(ctx context.Context, link string) (func(context.Context, string) (*httpx.Exchange, error), bool) {
	held, typed := r.holdSetPassword(ctx, link)
	if held == nil {
		return nil, false
	}
	c := &capture{method: held.Method, url: held.URL, header: held.Header, body: held.Body, cookie: held.Cookie}
	return func(ctx context.Context, pw string) (*httpx.Exchange, error) {
		return r.send(ctx, c, nil, func(b []byte, _ string) []byte { return swapPassword(b, typed, pw) })
	}, true
}

// resetShape sums up a response to a new password set by a reset link:
// its status, where it redirects, and whether its page says the link is
// refused.
func resetShape(ex *httpx.Exchange) string {
	loc := ""
	if l := ex.Response.Header.Get("Location"); l != "" {
		if u, err := ex.Request.URL.Parse(l); err == nil {
			loc = u.Path
		}
	}
	return fmt.Sprintf("%d %s refused=%t", ex.Response.StatusCode, loc, refusedWords.MatchString(visibleText(string(ex.Body))))
}

// findPassword signs the account in with each of pws in turn (each a
// single try), and keeps the first that works as its password.
func (r *resetter) findPassword(ctx context.Context, pws []string) bool {
	for _, pw := range pws {
		if ctx.Err() != nil {
			return false
		}
		try := *r.acct
		form := *r.acct.Form
		form.Password = auth.NewSecret(pw)
		try.Form = &form
		// A site that limits sign-ins refuses some of these for that, not
		// the password: wait it out, or the account's password is lost.
		if _, problem := signInAccountWaiting(signInOnce(ctx), r.env, &try, signInApart); problem == "" {
			r.acct.Form.Password = auth.NewSecret(pw)
			return true
		}
	}
	return false
}

// holdSetPassword opens link and fills a new password on the page it
// leads to, holding the request that sets it: nil when the page doesn't
// take one, or the request doesn't carry it as typed.
func (r *resetter) holdSetPassword(ctx context.Context, link string) (*browser.Held, string) {
	tab, err := r.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil, ""
	}
	defer tab.Close()
	site := r.env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	if err := tab.Navigate(ctx, link); err != nil {
		return nil, ""
	}
	tab.PressOnly(ctx)
	pw := resetPassword(r.acct)
	r.env.HTTP.AddSecrets(pw)
	held, err := tab.HoldSubmit(ctx, func() error {
		_, _ = tab.SetPassword(ctx, pw, browser.Identity{Email: r.email, Username: r.acct.Username})
		return nil
	}, func(o browser.Outbound) bool { return browser.SubmitRequest(o, site, "") }, 15*time.Second)
	if err != nil {
		r.env.Note("reset links used at once not tested: the page the link led to sent no new password")
		return nil, ""
	}
	if swapPassword(held.Body, pw, "x") == nil {
		r.env.Note("reset links used at once not tested: the new-password request doesn't carry the password as typed")
		return nil, ""
	}
	return held, pw
}

// testRateLimit asks for resetBurst reset emails for the account, one
// right after the other, unless the site already showed a limit, and
// reports every one arriving (auth.password-reset.no-rate-limit): anyone
// can fill a person's mailbox (or, by text message, run up costs) with
// them.
func (r *resetter) testRateLimit(ctx context.Context) {
	r.mu.Lock()
	limited := r.waited > 0 || r.throttleNoted
	r.mu.Unlock()
	if limited {
		return
	}
	mark, err := r.in.Mark(ctx)
	if err != nil {
		return
	}
	start := time.Now()
	var first *httpx.Exchange
	for i := range resetBurst {
		if ctx.Err() != nil {
			return
		}
		c, err := r.capture(ctx, r.email)
		if err != nil {
			return
		}
		ex, err := r.send(ctx, c, nil, nil)
		if err != nil {
			return
		}
		if first == nil {
			first = ex
		}
		if ex.Response.StatusCode == http.StatusTooManyRequests || throttleWords.MatchString(visibleText(r.followText(ctx, c, ex))) {
			r.env.Note("the site limits reset emails: it refused request " + strconv.Itoa(i+1) + " of " + strconv.Itoa(resetBurst) +
				" asked for one after the other")
			return
		}
	}
	asked := time.Since(start)
	links := map[string]bool{}
	_, _ = r.in.Wait(ctx, mark, func(m *inbox.Message) bool {
		if m.SentTo(r.email) {
			if l := m.Links(r.env.Target.Hostname()); len(l) > 0 {
				links[l[0]] = true
			}
		}
		return len(links) >= resetBurst
	})
	if len(links) < resetBurst {
		r.env.Note(fmt.Sprintf("%d of %d reset emails asked for one after the other arrived: the site may limit them without saying so",
			len(links), resetBurst))
		return
	}
	ev := first.Evidence()
	ev.Data = map[string]string{"email": r.email, "requests": strconv.Itoa(resetBurst), "emails": strconv.Itoa(len(links)),
		"asked_within": asked.Round(time.Second).String(),
		"how": fmt.Sprintf("%d password reset emails asked for, one right after the other (within %s), all arrived",
			resetBurst, asked.Round(time.Second))}
	r.env.Emit(finding.Finding{RuleID: ruleResetRateLimit, Confidence: finding.ConfidenceFirm,
		Location: r.location(first), Evidence: ev})
}

// followText is a reset request's answer, with the page it redirects to.
func (r *resetter) followText(ctx context.Context, c *capture, ex *httpx.Exchange) string {
	text := string(ex.Body)
	if loc := ex.Response.Header.Get("Location"); loc != "" && ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 400 {
		if u, err := ex.Request.URL.Parse(loc); err == nil && strings.EqualFold(u.Host, r.env.Target.Host) {
			if req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, u.String(), nil); err == nil {
				req.Header.Set("Cookie", mergeCookies(c.cookie, ex.Response.Header.Values("Set-Cookie")))
				if next, err := r.env.HTTP.Do(req); err == nil {
					text += " " + string(next.Body)
				}
			}
		}
	}
	return text
}
