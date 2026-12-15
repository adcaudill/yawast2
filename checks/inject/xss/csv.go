package xss

import (
	"bytes"
	"context"
	"encoding/csv"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// CSV (formula) injection: a stored value an export writes into a cell as
// it is. A cell that starts with =, +, -, or @ is a formula to the
// spreadsheet that opens the file, which can run commands (DDE) or send
// the sheet's data away (HYPERLINK, WEBSERVICE).

const ruleCSV = "inject.csv"

// maxExports bounds the exports fetched.
const maxExports = 10

// exportLink is a link that likely downloads a spreadsheet.
var exportLink = regexp.MustCompile(`(?i)\.csv\b|\bcsv\b|export|download`)

// isCSV reports a response that is a CSV file.
func isCSV(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	cd := strings.ToLower(ex.Response.Header.Get("Content-Disposition"))
	return strings.Contains(ct, "csv") || strings.Contains(ct, "ms-excel") || strings.Contains(cd, ".csv")
}

// exports are the site's CSV exports the crawl saw: CSV responses, and
// links (by text or URL) to an export, fetched.
func (st *storedRun) exports() []string {
	var out []string
	seen := map[string]bool{}
	add := func(u *url.URL) {
		if u == nil || !strings.EqualFold(u.Host, st.env.Target.Host) || len(out) >= maxExports ||
			(!st.env.Settings.Destructive && inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found()) {
			return
		}
		c := *u
		c.Fragment = ""
		if k := c.String(); !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for _, ex := range facts.SortedPages(st.env.KB) {
		if ex.Request.Method == http.MethodGet && isCSV(ex) {
			add(ex.Request.URL)
		}
	}
	for _, ex := range facts.SortedPages(st.env.KB) {
		if !strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html") {
			continue
		}
		links, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
		for _, l := range links {
			if l.Anchor && !l.Confirms && exportLink.MatchString(l.URL.String()+" "+l.Text) {
				add(l.URL)
			}
		}
	}
	return out
}

// formulaCell finds a CSV cell that starts with marker's formula
// (=marker), as a spreadsheet reads it: not escaped by a leading quote,
// tab, or space.
func formulaCell(body []byte, marker string) string {
	for _, sep := range []rune{',', ';', '\t'} {
		r := csv.NewReader(bytes.NewReader(body))
		r.LazyQuotes, r.FieldsPerRecord, r.Comma = true, -1, sep
		recs, err := r.ReadAll()
		if err != nil {
			continue
		}
		for _, rec := range recs {
			for _, cell := range rec {
				if strings.HasPrefix(cell, "="+marker) {
					return cell
				}
			}
		}
	}
	return ""
}

// testCSV finds the exports that show a stored seed, and for each such
// seed (one per export) stores a formula naming a marker, =ywmarker
// (inert: a name no spreadsheet knows), and fetches the export again.
func (st *storedRun) testCSV(ctx context.Context, seeds []*seed) {
	exports := st.exports()
	if len(exports) == 0 {
		return
	}
	done := map[string]bool{}
	for _, u := range exports {
		if ctx.Err() != nil {
			return
		}
		ex, err := st.env.HTTP.Get(ctx, u)
		if err != nil || ex.Response.StatusCode >= 400 || !isCSV(ex) {
			continue
		}
		for _, sd := range seeds {
			if done[u] || !bytes.Contains(ex.Body, []byte(sd.token)) || (sd.probe == nil && sd.prefix != "") {
				continue
			}
			done[u] = true
			m := "yw" + inject.Letters(8)
			payload := "=" + m
			var sub *httpx.Exchange
			if sd.sub.Kind == "json" {
				if sub, err = st.store.SendJSON(ctx, sd.point, payload); err != nil {
					continue
				}
			} else {
				sub, _ = st.store.Submit(ctx, sd.sub, map[string]string{sd.point.Name: payload})
			}
			got, err := st.env.HTTP.Get(ctx, u)
			if err != nil {
				continue
			}
			cell := formulaCell(got.Body, m)
			st.env.Log.Debug("stored formula", "export", u, "field", sd.point.Name, "shown", bytes.Contains(got.Body, []byte(m)), "cell", cell)
			if cell == "" {
				continue
			}
			ev := got.Evidence()
			ev.Payload = payload
			ev.Highlight = cell
			ev.Data = map[string]string{"export": u, "how": "a stored value starting with = is written into the export's cell as it is (" + cell + "): a spreadsheet opening it runs it as a formula"}
			if sub != nil {
				ev.Related = append(ev.Related, sub.Exchange("The submission"))
			}
			st.env.Emit(finding.Finding{RuleID: ruleCSV, Confidence: finding.ConfidenceCertain, Evidence: ev,
				Location: finding.Location{URL: sd.point.URL.String(), Method: sd.point.Method, Parameter: sd.point.Name,
					ParameterIn: string(sd.point.Location)}, Key: u})
		}
	}
}
