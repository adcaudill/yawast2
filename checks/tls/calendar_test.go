package tlscheck

import (
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestCalendar: a publicly trusted certificate under a root Mozilla will
// distrust in 60 days gets the finding and a calendar listing, in date
// order, its expiry, the distrust date, and the CA/Browser Forum's 47-day
// step it outlasts.
func TestCalendar(t *testing.T) {
	soon := time.Now().Add(60 * 24 * time.Hour).UTC()
	p := newPKI(t, map[string]string{"Test Root": soon.Format("2006-01-02")}, true)
	tmpl := leafTemplate()
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(90 * 24 * time.Hour)
	leaf, key := p.inter.Issue(t, tmpl, nil)
	rep := scan(t, serve(t, key, nil, leaf, p.inter.Cert), p.store, Certificate{})

	f := enginetest.Find(rep, ruleCADistrustUpcoming)
	if len(f) != 1 || f[0].Evidence.Data["root"] != "Test Root" || f[0].Evidence.Data["distrust_after"] != soon.Format("2006-01-02") {
		t.Fatalf("finding %+v\n%s", f, rules(rep))
	}
	obs := enginetest.Observations(rep, "tls.calendar")
	if len(obs) != 1 {
		t.Fatalf("calendar %+v", obs)
	}
	items := obs[0].Items
	if len(items) != 3 || !strings.Contains(items[0], "Mozilla stops trusting certificates Test Root issues") ||
		!strings.Contains(items[1], "the certificate expires") || !strings.Contains(items[2], "at most 47 days; this one lasts 90") {
		t.Errorf("items:\n%s", strings.Join(items, "\n"))
	}
	if !strings.HasPrefix(obs[0].Value, "next: "+soon.Format("2006-01-02")) {
		t.Errorf("value %q", obs[0].Value)
	}

	// Without a distrust date: no finding, and the calendar starts with the
	// expiry.
	q := newPKI(t, nil, true)
	leaf, key = q.inter.Issue(t, tmpl, nil)
	rep = scan(t, serve(t, key, nil, leaf, q.inter.Cert), q.store, Certificate{})
	if f := enginetest.Find(rep, ruleCADistrustUpcoming); len(f) != 0 {
		t.Errorf("finding without a distrust date: %+v", f)
	}
	if obs := enginetest.Observations(rep, "tls.calendar"); len(obs) != 1 || !strings.Contains(obs[0].Items[0], "expires") {
		t.Errorf("calendar %+v", obs)
	}
}
