// Command softwareversions writes internal/versions/software.json: the
// newest release of each product in internal/versions/sources.yaml, its
// release lines, and when support for each ends.
//
//	go run ./scripts/softwareversions
//
// A product whose source fails keeps the data it had, and the file keeps its
// date (as_of), which says when every source last answered. A change that a
// new release or the end of a line doesn't explain (a version going back or
// leaping ahead, a line gone or alive again) is written too, but named for review: a source's
// mistake, usually. In GitHub Actions, both go to the step's outputs
// ("review", "failed") and the job's summary.
//
// With -check DAYS it only says whether the data is older than that.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/adcaudill/yawast2/internal/versions"
)

const (
	sourcesPath = "internal/versions/sources.yaml"
	dataPath    = "internal/versions/software.json"
)

// Where the sources are asked; tests replace them.
var (
	endOfLifeURL = "https://endoflife.date/api/v1/products/%s/"
	remoteTags   = lsRemote
)

// source is a product in sources.yaml, which describes the fields.
type source struct {
	EndOfLife string    `yaml:"endoflife"`
	Skip      []string  `yaml:"skip"`
	Only      string    `yaml:"only"`
	Lines     yaml.Node `yaml:"lines"`
	Git       string    `yaml:"git"`
	Tags      string    `yaml:"tags"`
	Latest    string    `yaml:"latest"`
	Older     string    `yaml:"older"`
}

func main() {
	check := flag.Int("check", 0, "only check that the data is at most this many days old")
	flag.Parse()
	var err error
	if *check > 0 {
		err = fresh(*check, time.Now())
	} else {
		err = run(time.Now())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "softwareversions:", err)
		os.Exit(1)
	}
}

func fresh(days int, now time.Time) error {
	doc, err := read()
	if err != nil {
		return err
	}
	asOf, err := time.Parse(time.DateOnly, doc.AsOf)
	if err != nil {
		return fmt.Errorf("as_of: %w", err)
	}
	if age := int(now.Sub(asOf).Hours() / 24); age > days {
		return fmt.Errorf("%s is %d days old: run scripts/update-versions.sh, or see why the update-versions workflow fails", dataPath, age)
	}
	return nil
}

func read() (versions.Document, error) {
	var doc versions.Document
	data, err := os.ReadFile(dataPath)
	if err != nil {
		return doc, err
	}
	return doc, json.Unmarshal(data, &doc)
}

func run(now time.Time) error {
	raw, err := os.ReadFile(sourcesPath)
	if err != nil {
		return err
	}
	sources, err := parseSources(raw)
	if err != nil {
		return err
	}
	old, err := read()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	doc, changes, review, failed := update(sources, old, now)
	out := encode(doc)
	if _, err := versions.Parse(out, dataPath); err != nil {
		return err // never written: yawast couldn't read it
	}
	if err := os.WriteFile(dataPath, out, 0o644); err != nil { //nolint:gosec // a file of the repository
		return err
	}
	report(os.Stdout, changes, review, failed)
	if f := os.Getenv("GITHUB_STEP_SUMMARY"); f != "" {
		if err := appendTo(f, func(w io.Writer) { report(w, changes, review, failed) }); err != nil {
			return err
		}
	}
	if f := os.Getenv("GITHUB_OUTPUT"); f != "" {
		return appendTo(f, func(w io.Writer) {
			fmt.Fprintf(w, "review=%t\nfailed=%t\n", len(review) > 0, len(failed) > 0)
		})
	}
	if len(failed) > 0 {
		return errors.New("some sources failed")
	}
	return nil
}

// encode writes the document with a release line on each line of text, the
// newest first, so a change reads as one.
func encode(doc versions.Document) []byte {
	str := func(v any) string { b, _ := json.Marshal(v); return string(b) } //nolint:errchkjson // strings, and structs of them
	var b bytes.Buffer
	fmt.Fprintf(&b, "{\n\t\"format\": %d,\n\t\"as_of\": %s,\n\t\"products\": {", doc.Format, str(doc.AsOf))
	sep := "\n"
	for _, name := range slices.Sorted(maps.Keys(doc.Products)) {
		p := doc.Products[name]
		fmt.Fprintf(&b, "%s\t\t%s: {\"latest\": %s", sep, str(name), str(p.Latest))
		sep = ",\n"
		if p.Older != "" {
			fmt.Fprintf(&b, ", \"older\": %s", str(p.Older))
		}
		if len(p.Lines) > 0 {
			b.WriteString(", \"lines\": {")
			lsep := "\n"
			for _, l := range newestFirst(maps.Keys(p.Lines)) {
				fmt.Fprintf(&b, "%s\t\t\t%s: %s", lsep, str(l), str(p.Lines[l]))
				lsep = ",\n"
			}
			b.WriteString("\n\t\t}")
		}
		b.WriteString("}")
	}
	b.WriteString("\n\t}\n}\n")
	return b.Bytes()
}

func newestFirst(lines iter.Seq[string]) []string {
	return slices.SortedFunc(lines, func(a, b string) int { return versions.CompareStrings(b, a) })
}

func parseSources(raw []byte) (map[string]source, error) {
	var sources map[string]source
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&sources); err != nil {
		return nil, fmt.Errorf("%s: %w", sourcesPath, err)
	}
	for name, s := range sources {
		n := 0
		for _, set := range []bool{s.EndOfLife != "", s.Git != "", s.Latest != ""} {
			if set {
				n++
			}
		}
		if n != 1 {
			return nil, fmt.Errorf("%s: %s needs one of endoflife, git, or latest", sourcesPath, name)
		}
		if s.Git != "" && s.Tags == "" {
			return nil, fmt.Errorf("%s: %s needs tags", sourcesPath, name)
		}
	}
	return sources, nil
}

// update asks every source. changes, review, and failed describe, in order
// of product, what's new, what needs a person's eyes, and what didn't
// answer.
func update(sources map[string]source, old versions.Document, now time.Time) (doc versions.Document, changes, review, failed []string) {
	doc = versions.Document{Format: versions.Format, AsOf: now.UTC().Format(time.DateOnly), Products: map[string]versions.Product{}}
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		was, had := old.Products[name]
		p, err := fetch(sources[name])
		if err != nil {
			failed = append(failed, name+": "+err.Error())
			if had {
				doc.Products[name] = was
			}
			continue
		}
		doc.Products[name] = p
		if !had {
			changes = append(changes, name+": added, "+p.Latest)
			continue
		}
		c, r := compare(was, p)
		for _, s := range c {
			changes = append(changes, name+": "+s)
		}
		for _, s := range r {
			review = append(review, name+": "+s)
		}
	}
	for name := range old.Products {
		if _, ok := sources[name]; !ok {
			review = append(review, name+": no longer in sources.yaml")
		}
	}
	sort.Strings(review)
	if len(failed) > 0 && old.AsOf != "" {
		doc.AsOf = old.AsOf
	}
	return doc, changes, review, failed
}

// compare describes what changed in a product, and what of it a release or
// a line's end doesn't explain.
func compare(was, now versions.Product) (changes, review []string) {
	version := func(what, a, b string) {
		if a == b {
			return
		}
		s := fmt.Sprintf("%s %s → %s", what, orNone(a), orNone(b))
		changes = append(changes, s)
		av, _ := versions.ParseVersion(a)
		// A leap over a major version is a tag that isn't a release
		// (Superset's 2020.51.1), more often than one missed for that long.
		if bv, ok := versions.ParseVersion(b); !ok || versions.Compare(bv, av) < 0 || (len(av) > 0 && bv[0] > av[0]+1) {
			review = append(review, s)
		}
	}
	version("latest", was.Latest, now.Latest)
	if was.Older != now.Older {
		changes = append(changes, fmt.Sprintf("older %q → %q", was.Older, now.Older))
	}
	lines := map[string]bool{}
	for l := range was.Lines {
		lines[l] = true
	}
	for l := range now.Lines {
		lines[l] = true
	}
	for _, l := range newestFirst(maps.Keys(lines)) {
		a, had := was.Lines[l]
		b, has := now.Lines[l]
		switch {
		case !has:
			changes = append(changes, "line "+l+" gone")
			review = append(review, "line "+l+" gone")
		case !had:
			changes = append(changes, "new line "+l+", "+orNone(b.Latest))
		default:
			version(l, a.Latest, b.Latest)
			if a.EOL != b.EOL {
				s := fmt.Sprintf("%s end of life %s → %s", l, orNone(a.EOL), orNone(b.EOL))
				changes = append(changes, s)
				if b.EOL == "" {
					review = append(review, s)
				}
			}
		}
	}
	return changes, review
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func report(w io.Writer, changes, review, failed []string) {
	section := func(title string, items []string) {
		if len(items) > 0 {
			fmt.Fprintf(w, "### %s\n\n- %s\n\n", title, strings.Join(items, "\n- "))
		}
	}
	section("Sources that failed", failed)
	section("Needs review", review)
	section("Changes", changes)
	if len(changes)+len(failed)+len(review) == 0 {
		fmt.Fprintln(w, "Every version is current.")
	}
}

func appendTo(path string, write func(io.Writer)) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // GitHub Actions names it
	if err != nil {
		return err
	}
	write(f)
	return f.Close()
}

func fetch(s source) (versions.Product, error) {
	switch {
	case s.EndOfLife != "":
		return fromEndOfLife(s)
	case s.Git != "":
		return fromGit(s)
	}
	p := versions.Product{Latest: s.Latest, Older: s.Older}
	if !s.Lines.IsZero() {
		if err := s.Lines.Decode(&p.Lines); err != nil {
			return p, err
		}
	}
	return p, nil
}

var (
	lineName = regexp.MustCompile(`^\d+(?:\.\d+)*$`)
	isoDate  = regexp.MustCompile(`^\d{4}-\d\d-\d\d$`)
)

type release struct {
	Name    string  `json:"name"`
	IsEOL   bool    `json:"isEol"`
	EOLFrom *string `json:"eolFrom"`
	Latest  *struct {
		Name string `json:"name"`
	} `json:"latest"`
}

// line is a release's entry: its newest version's numbers, and its end.
func (r release) line() (versions.Line, error) {
	var l versions.Line
	if r.Latest != nil {
		l.Latest = versions.Numbers(r.Latest.Name)
	}
	switch {
	case r.EOLFrom != nil && isoDate.MatchString(*r.EOLFrom):
		l.EOL = *r.EOLFrom
	case r.EOLFrom != nil && *r.EOLFrom != "":
		return l, fmt.Errorf("release %s: end of life %q isn't a date", r.Name, *r.EOLFrom)
	case r.IsEOL:
		l.EOL = versions.EOLUnknown
	}
	return l, nil
}

func fromEndOfLife(s source) (versions.Product, error) {
	p := versions.Product{Older: s.Older, Lines: map[string]versions.Line{}}
	var doc struct {
		Result struct {
			Releases []release `json:"releases"`
		} `json:"result"`
	}
	if err := get(fmt.Sprintf(endOfLifeURL, s.EndOfLife), &doc); err != nil {
		return p, err
	}
	byName := map[string]release{}
	for _, r := range doc.Result.Releases {
		byName[r.Name] = r
	}
	if s.Only != "" {
		l, err := byName[s.Only].line()
		if err != nil || l.Latest == "" {
			return p, fmt.Errorf("no version for release %q (%w)", s.Only, err)
		}
		return versions.Product{Latest: l.Latest, Older: s.Older}, nil
	}
	if !s.Lines.IsZero() {
		var ours map[string][]string
		if err := s.Lines.Decode(&ours); err != nil {
			return p, err
		}
		for name, theirs := range ours {
			end := ""
			for _, t := range theirs {
				r, ok := byName[t]
				if !ok {
					return p, fmt.Errorf("no release %q", t)
				}
				l, err := r.line()
				if err != nil {
					return p, err
				}
				if l.EOL == "" { // one of them has no end: nor has the line
					end = ""
					break
				}
				end = max(end, l.EOL)
			}
			p.Lines[name] = versions.Line{Latest: name, EOL: end}
		}
	} else {
		for _, r := range doc.Result.Releases {
			if slices.Contains(s.Skip, r.Name) || !lineName.MatchString(r.Name) {
				continue
			}
			l, err := r.line()
			if err != nil {
				return p, err
			}
			p.Lines[r.Name] = l
		}
	}
	// The newest version of a line that isn't at its end.
	for _, l := range p.Lines {
		if l.EOL != versions.EOLUnknown && !versions.Ended(l.EOL, time.Now()) && l.Latest != "" && versions.CompareStrings(l.Latest, p.Latest) > 0 {
			p.Latest = l.Latest
		}
	}
	if p.Latest == "" {
		return p, errors.New("no maintained release")
	}
	return p, nil
}

func fromGit(s source) (versions.Product, error) {
	p := versions.Product{Older: s.Older}
	rx, err := regexp.Compile(s.Tags)
	if err != nil {
		return p, err
	}
	var tags []string
	if err := retry(func() (err error) { tags, err = remoteTags(s.Git); return err }); err != nil {
		return p, err
	}
	for _, t := range tags {
		if m := rx.FindStringSubmatch(t); m != nil {
			if v := strings.Join(m[1:], "."); versions.CompareStrings(v, p.Latest) > 0 {
				p.Latest = v
			}
		}
	}
	if p.Latest == "" {
		return p, fmt.Errorf("no tag of %s matches %s", s.Git, s.Tags)
	}
	return p, nil
}

// lsRemote lists a repository's tags. (GitHub's API gives them in pages, by
// name, and its list of releases, each with its notes, times out for some.)
func lsRemote(repo string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "ls-remote", "--tags", "--refs", "--", repo) //nolint:gosec // from sources.yaml
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-remote %s: %w", repo, err)
	}
	var tags []string
	for _, line := range strings.Split(string(out), "\n") {
		if _, t, ok := strings.Cut(line, "refs/tags/"); ok {
			tags = append(tags, strings.TrimSpace(t))
		}
	}
	return tags, nil
}

var client = &http.Client{Timeout: 30 * time.Second}

// retryWait is the wait before a source is asked again, doubled each time.
var retryWait = 2 * time.Second

func retry(f func() error) error {
	var err error
	for try, wait := 0, retryWait; try < 3; try, wait = try+1, wait*2 {
		if try > 0 {
			time.Sleep(wait)
		}
		if err = f(); err == nil {
			return nil
		}
	}
	return err
}

func get(u string, into any) error { return retry(func() error { return getOnce(u, into) }) }

func getOnce(u string, into any) error {
	req, err := http.NewRequest(http.MethodGet, u, nil) //nolint:noctx // the client has a timeout
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "yawast-softwareversions")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(into)
}
