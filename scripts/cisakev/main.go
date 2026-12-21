// Command cisakev writes dev-docs/cisa-kev.md: CISA's Known Exploited
// Vulnerabilities catalog, the entries a web scanner can reach broken down
// by platform and license, each with yawast's status from dev-docs/cve.md.
//
// The classification (web, os, license, category) is kept per CVE in
// scripts/cisakev/classification.json, a reviewed judgment the catalog
// doesn't carry. With -kev (a path or URL to the catalog's JSON), entries
// it adds are merged in, unclassified, for review; the document lists them.
//
//	go run ./scripts/cisakev [-kev https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json]
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	classificationPath = "scripts/cisakev/classification.json"
	cvePath            = "dev-docs/cve.md"
	outPath            = "dev-docs/cisa-kev.md"
)

type entry struct {
	CVE        string `json:"cve"`
	Vendor     string `json:"vendor"`
	Product    string `json:"product"`
	Name       string `json:"name"`
	Added      string `json:"added"`
	Ransomware bool   `json:"ransomware"`
	Web        *bool  `json:"web"` // nil: not yet classified
	OS         string `json:"os"`
	License    string `json:"license"`
	Category   string `json:"category"`
	Reason     string `json:"reason"`
}

type classification struct {
	Source         string  `json:"source"`
	CatalogVersion string  `json:"catalogVersion"`
	Note           string  `json:"note"`
	Entries        []entry `json:"vulnerabilities"`
}

// status is yawast's coverage of one CVE, from cve.md.
type status struct {
	kind  string // Probe, Generic, Weakness, Version, Covered; "investigated"; "" (none)
	check string
}

var cveID = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)

func main() {
	kev := flag.String("kev", "", "the catalog's JSON (a path or URL) to merge new entries from")
	flag.Parse()
	c := load()
	if *kev != "" {
		merge(&c, *kev)
		save(c)
	}
	st := statuses()
	if err := os.WriteFile(outPath, []byte(render(c, st)), 0o644); err != nil { //nolint:gosec // a document in the repository
		fail(err)
	}
	fmt.Println("wrote", outPath)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "cisakev:", err)
	os.Exit(1)
}

func load() classification {
	b, err := os.ReadFile(classificationPath)
	if err != nil {
		fail(err)
	}
	var c classification
	if err := json.Unmarshal(b, &c); err != nil {
		fail(err)
	}
	return c
}

func save(c classification) {
	sort.Slice(c.Entries, func(i, j int) bool { return c.Entries[i].CVE < c.Entries[j].CVE })
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // names hold & and <, kept readable
	enc.SetIndent("", " ")
	if err := enc.Encode(c); err != nil {
		fail(err)
	}
	if err := os.WriteFile(classificationPath, buf.Bytes(), 0o644); err != nil { //nolint:gosec // data in the repository
		fail(err)
	}
}

// merge adds the catalog's entries the classification lacks, unclassified,
// and refreshes the catalog's own fields of those it has.
func merge(c *classification, src string) {
	var data []byte
	var err error
	if strings.HasPrefix(src, "http") {
		res, gerr := http.Get(src) //nolint:gosec,noctx // a URL the user gives, for a maintenance script
		if gerr != nil {
			fail(gerr)
		}
		data, err = io.ReadAll(res.Body)
		_ = res.Body.Close()
	} else {
		data, err = os.ReadFile(src) //nolint:gosec // a path the user gives, for a maintenance script
	}
	if err != nil {
		fail(err)
	}
	var feed struct {
		CatalogVersion string `json:"catalogVersion"`
		Vulns          []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			Name       string `json:"vulnerabilityName"`
			Added      string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &feed); err != nil {
		fail(err)
	}
	have := map[string]int{}
	for i, e := range c.Entries {
		have[e.CVE] = i
	}
	added := 0
	for _, v := range feed.Vulns {
		e := entry{CVE: v.CVE, Vendor: v.Vendor, Product: v.Product, Name: v.Name, Added: v.Added, Ransomware: v.Ransomware == "Known"}
		if i, ok := have[v.CVE]; ok {
			old := c.Entries[i]
			e.Web, e.OS, e.License, e.Category, e.Reason = old.Web, old.OS, old.License, old.Category, old.Reason
			c.Entries[i] = e
			continue
		}
		c.Entries = append(c.Entries, e)
		added++
	}
	c.CatalogVersion = feed.CatalogVersion
	fmt.Printf("merged catalog %s: %d new entries, unclassified\n", feed.CatalogVersion, added)
}

// statuses reads cve.md: a CVE in a table row is detected (its last cell
// says how, the one before which check); one only in the "Not listed"
// notes was investigated and isn't detected.
func statuses() map[string]status {
	b, err := os.ReadFile(cvePath)
	if err != nil {
		fail(err)
	}
	s := string(b)
	st := map[string]status{}
	rank := map[string]int{"Probe": 5, "Generic": 4, "Covered": 3, "Version": 2, "Weakness": 1}
	for _, line := range strings.Split(s, "\n") {
		if !strings.HasPrefix(line, "|") || !strings.Contains(line, "CVE-") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if len(cells) < 3 {
			continue
		}
		kind := ""
		last := cells[len(cells)-1]
		for k := range rank {
			if strings.Contains(last, k) {
				kind = k
			}
		}
		if kind == "" {
			continue
		}
		// The check's ID, without its level and notes ("apps.wso2,
		// intrusive (the marker file stays)").
		check := strings.ReplaceAll(cells[len(cells)-2], "`", "")
		if i := strings.IndexAny(check, ", ("); i >= 0 {
			check = check[:i]
		}
		for _, id := range cveID.FindAllString(line, -1) {
			if old, ok := st[id]; !ok || rank[kind] > rank[old.kind] {
				st[id] = status{kind: kind, check: check}
			}
		}
	}
	if i := strings.Index(s, "Not listed"); i >= 0 {
		notes := s[i:]
		if j := strings.Index(notes, "Keep this current"); j >= 0 {
			notes = notes[:j]
		}
		for _, id := range cveID.FindAllString(notes, -1) {
			if _, ok := st[id]; !ok {
				st[id] = status{kind: "investigated"}
			}
		}
	}
	return st
}

func detected(s status) bool { return s.kind != "" && s.kind != "investigated" }

// osOrder are the platform sections, in order, with their headings.
var osOrder = []struct{ key, title, about string }{
	{"linux", "Linux", "Products that run on Linux only."},
	{"windows", "Windows", "Products that run on Windows only (Exchange, SharePoint, IIS-hosted applications, and others)."},
	{"macos", "macOS", "Products that run on macOS only."},
	{"cross-platform", "Cross-platform", "Products that run on several operating systems: most Java, PHP, Python and Node.js applications, and most open-source servers."},
	{"appliance", "Appliances", "Vendor network and security appliances and embedded devices with their own operating system (most are Linux underneath): VPN gateways, firewalls, routers, cameras, NAS."},
	{"mobile", "Mobile", "iOS and Android."},
	{"other", "Other", "Mainframe, industrial control, and anything else."},
}

// requested are the platforms always listed in the summary, entries or not.
var requested = map[string]bool{"linux": true, "windows": true, "macos": true}

func render(c classification, st map[string]status) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	var web, nonWeb, unclassified []entry
	for _, e := range c.Entries {
		switch {
		case e.Web == nil:
			unclassified = append(unclassified, e)
		case *e.Web:
			web = append(web, e)
		default:
			nonWeb = append(nonWeb, e)
		}
	}
	count := func(es []entry, f func(entry) bool) int {
		n := 0
		for _, e := range es {
			if f(e) {
				n++
			}
		}
		return n
	}
	webDetected := count(web, func(e entry) bool { return detected(st[e.CVE]) })
	webInvestigated := count(web, func(e entry) bool { return st[e.CVE].kind == "investigated" })

	w("# CISA KEV coverage\n\n")
	w("<!-- Generated by `go run ./scripts/cisakev` from scripts/cisakev/classification.json and dev-docs/cve.md; edit those, not this file. -->\n\n")
	w("CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog (version %s, %d entries), ", c.CatalogVersion, len(c.Entries))
	w("the vulnerabilities a web scanner can reach broken down by platform and license, and yawast's coverage of each, from [cve.md](cve.md).\n\n")
	w("**Web** means the vulnerability is exploited by HTTP(S) requests to a server-side component: a web application, web server, HTTP API, application server, ")
	w("a web management interface, an HTTP VPN portal, or an appliance's web service. Client-side software, local privilege escalation, kernel bugs, ")
	w("non-HTTP protocols (SMB, RDP, SSH, IKE, Java RMI/T3/IIOP, AJP, OpenWire) and malicious documents are not. The decision is per CVE, not per product: ")
	w("an Exchange flaw reached over HTTP is web, a Windows kernel flaw isn't. The classification (web, platform, license, category) is a reviewed judgment ")
	w("kept in `scripts/cisakev/classification.json`; correct an entry there and regenerate.\n\n")
	w("**Status:** ✅ detected (Probe: a check written for it; Generic: a general check validated on it; Weakness: a rule whose well-known example it is; ")
	w("Version: read from the version), 🔍 investigated and not detected: tried in a lab, or reviewed where no lab can be built (cve.md says why), — not yet looked at.\n\n")

	w("## Summary\n\n")
	w("| | Entries | Detected | Investigated | Not yet |\n|---|---|---|---|---|\n")
	w("| Web | %d | %d | %d | %d |\n", len(web), webDetected, webInvestigated, len(web)-webDetected-webInvestigated)
	w("| Not web | %d | %d | | |\n", len(nonWeb), count(nonWeb, func(e entry) bool { return detected(st[e.CVE]) }))
	if len(unclassified) > 0 {
		w("| Unclassified | %d | | | |\n", len(unclassified))
	}
	w("\nWeb entries by platform and license (detected / entries):\n\n")
	w("| Platform | Open source | Commercial | All |\n|---|---|---|---|\n")
	for _, o := range osOrder {
		in := func(lic string) []entry {
			var out []entry
			for _, e := range web {
				if e.OS == o.key && (lic == "" || e.License == lic) {
					out = append(out, e)
				}
			}
			return out
		}
		cell := func(es []entry) string {
			if len(es) == 0 {
				return "—"
			}
			return fmt.Sprintf("%d / %d", count(es, func(e entry) bool { return detected(st[e.CVE]) }), len(es))
		}
		title := "[" + o.title + "](#" + anchor(o.title) + ")"
		if len(in("")) == 0 {
			if !requested[o.key] {
				continue
			}
			title = o.title // asked for, but no web entries
		}
		w("| %s | %s | %s | %s |\n", title, cell(in("oss")), cell(in("commercial")), cell(in("")))
	}

	for _, o := range osOrder {
		if !requested[o.key] || count(web, func(e entry) bool { return e.OS == o.key }) > 0 {
			continue
		}
		if n := count(nonWeb, func(e entry) bool { return e.OS == o.key }); n > 0 {
			w("\nNone of the catalog's %d %s entries is web: all are client-side or local.\n", n, o.title)
		}
	}

	// The products with the most web entries not yet covered: where new
	// checks reach the most.
	type prod struct {
		vendor, product, os, license string
		total, open                  int
	}
	byProd := map[string]*prod{}
	for _, e := range web {
		k := e.Vendor + "\x00" + e.Product
		p := byProd[k]
		if p == nil {
			p = &prod{vendor: e.Vendor, product: e.Product, os: e.OS, license: e.License}
			byProd[k] = p
		}
		p.total++
		if st[e.CVE].kind == "" {
			p.open++
		}
	}
	var prods []*prod
	for _, p := range byProd {
		if p.open > 0 {
			prods = append(prods, p)
		}
	}
	sort.Slice(prods, func(i, j int) bool {
		if prods[i].open != prods[j].open {
			return prods[i].open > prods[j].open
		}
		return prods[i].vendor+prods[i].product < prods[j].vendor+prods[j].product
	})
	w("\n## Products with the most web entries not yet looked at\n\n")
	w("| Product | Not yet | Web entries | Platform | License |\n|---|---|---|---|---|\n")
	for i, p := range prods {
		if i >= 40 {
			break
		}
		w("| %s %s | %d | %d | %s | %s |\n", esc(p.vendor), esc(p.product), p.open, p.total, p.os, licenseName(p.license))
	}

	w("\n## Web entries\n")
	for _, o := range osOrder {
		var sect []entry
		for _, e := range web {
			if e.OS == o.key {
				sect = append(sect, e)
			}
		}
		if len(sect) == 0 {
			continue
		}
		w("\n### %s\n\n%s\n", o.title, o.about)
		for _, lic := range []string{"oss", "commercial"} {
			var rows []entry
			for _, e := range sect {
				if e.License == lic {
					rows = append(rows, e)
				}
			}
			if len(rows) == 0 {
				continue
			}
			sortEntries(rows)
			w("\n#### %s, %s (%d; %d detected)\n\n", o.title, licenseName(lic), len(rows), count(rows, func(e entry) bool { return detected(st[e.CVE]) }))
			table(&b, rows, st)
		}
	}

	var netDetected []entry
	for _, e := range nonWeb {
		if detected(st[e.CVE]) {
			netDetected = append(netDetected, e)
		}
	}
	if len(netDetected) > 0 {
		sortEntries(netDetected)
		w("\n## Not web, detected anyway\n\nEntries outside the web classification that yawast's network or TLS checks detect.\n\n")
		table(&b, netDetected, st)
	}

	w("\n## Not web\n\nNot listed one by one: %d entries, by platform and license.\n\n", len(nonWeb))
	w("| Platform | Open source | Commercial |\n|---|---|---|\n")
	for _, o := range osOrder {
		oss := count(nonWeb, func(e entry) bool { return e.OS == o.key && e.License == "oss" })
		com := count(nonWeb, func(e entry) bool { return e.OS == o.key && e.License == "commercial" })
		if oss+com > 0 {
			w("| %s | %d | %d |\n", o.title, oss, com)
		}
	}
	if len(unclassified) > 0 {
		sortEntries(unclassified)
		w("\n## Unclassified\n\nAdded to the catalog since the classification was reviewed: classify them in `scripts/cisakev/classification.json`.\n\n")
		table(&b, unclassified, st)
	}
	return b.String()
}

func sortEntries(es []entry) {
	sort.Slice(es, func(i, j int) bool {
		a, b := strings.ToLower(es[i].Vendor+" "+es[i].Product), strings.ToLower(es[j].Vendor+" "+es[j].Product)
		if a != b {
			return a < b
		}
		return es[i].CVE < es[j].CVE
	})
}

func table(b *strings.Builder, rows []entry, st map[string]status) {
	b.WriteString("| CVE | Product | Vulnerability | Added | Ransomware | Status |\n|---|---|---|---|---|---|\n")
	for _, e := range rows {
		rw := ""
		if e.Ransomware {
			rw = "yes"
		}
		fmt.Fprintf(b, "| %s | %s %s | %s | %s | %s | %s |\n", e.CVE, esc(e.Vendor), esc(e.Product), esc(e.Name), e.Added, rw, statusCell(st[e.CVE]))
	}
}

func statusCell(s status) string {
	switch s.kind {
	case "":
		return "—"
	case "investigated":
		return "🔍 investigated"
	}
	if s.check == "" {
		return "✅ " + s.kind
	}
	return "✅ " + s.kind + ": `" + s.check + "`"
}

func licenseName(l string) string {
	if l == "oss" {
		return "open source"
	}
	return "commercial"
}

func esc(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

// anchor is a heading's GitHub anchor.
func anchor(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), " ", "-")
}
