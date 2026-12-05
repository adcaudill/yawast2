package mailx

import (
	"context"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/dnsx"
)

// BIMI is a domain's BIMI record (default._bimi), which lets mail clients
// show a brand logo for authenticated mail.
type BIMI struct {
	Record  string
	Found   bool
	Logo    string // l=: an HTTPS URL of an SVG Tiny PS logo ("" to decline)
	VMC     string // a=: an HTTPS URL of a Verified Mark Certificate
	Invalid string
}

// LookupBIMI fetches domain's default BIMI record.
func LookupBIMI(ctx context.Context, c *dnsx.Client, domain string) (*BIMI, error) {
	txts, _, err := TXT(ctx, c, "default._bimi."+domain)
	if err != nil {
		return nil, err
	}
	b := &BIMI{}
	for _, t := range txts {
		if strings.Contains(strings.ToLower(t), "v=bimi1") {
			b.Found, b.Record = true, strings.TrimSpace(t)
			break
		}
	}
	if !b.Found {
		return b, nil
	}
	tags, order, bad := Tags(b.Record)
	switch {
	case len(order) == 0 || order[0] != "v" || tags["v"] != "BIMI1":
		b.Invalid = "the record must start with v=BIMI1"
		return b, nil
	case len(bad) > 0:
		b.Invalid = "malformed tag: " + bad[0]
		return b, nil
	}
	b.Logo, b.VMC = tags["l"], tags["a"]
	for name, u := range map[string]string{"l": b.Logo, "a": b.VMC} {
		if u == "" {
			continue
		}
		if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.Host == "" {
			b.Invalid = name + "= must be an HTTPS URL, not " + u
			return b, nil
		}
	}
	return b, nil
}
