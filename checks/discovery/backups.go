package discovery

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Backups{}) }

const (
	ruleBackupArchive = "http.files.backup.archive"
	ruleBackupSource  = "http.files.backup.source"
	ruleBackupCopy    = "http.files.backup"
)

// Request budget: the check sends roughly 15 requests per crawled page and
// 6 per directory, which is why it is opt-in.
const (
	maxBackupCandidates = 3000
	backupWorkers       = 4
)

// Backups looks for backup copies of crawled pages (page.php.bak, page.php~,
// .page.php.swp, ...), archives of crawled directories (/admin.zip), and
// site-wide archives and database dumps in the web root (/backup.zip,
// /example.com.tar.gz, /dump.sql).
//
// It is opt-in: it multiplies the scan's requests by the number of crawled
// pages.
//
// Archives and dumps are confirmed by their content (file signatures, dump
// headers). A copy of a page counts only if it is neither the site's
// "not found" response for a random name of the same form (fetched only when
// a candidate returns 200) nor the page itself, which is what a server that
// executes page.php.bak as PHP, or ignores the suffix, returns. Both are
// compared with inject.Comparer, which learns each page's dynamic content.
type Backups struct{}

func (Backups) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.backups",
		Name: "Backup files",
		Description: "Requests backup and editor copies of crawled pages, archives of crawled directories, and " +
			"site archives and database dumps in the web root. Off by default: it sends many requests.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		OptIn:         true,
		Tags:          []string{"files", "backup"},
		Rules:         []string{ruleBackupArchive, ruleBackupSource, ruleBackupCopy},
	}
}

type candidateKind int

const (
	copyOf    candidateKind = iota // a copy of a page: must differ from it and from the soft 404
	swapOf                         // a Vim swap file of a page: confirmed by signature
	archiveOf                      // an archive: confirmed by signature
	dumpOf                         // a database dump: confirmed by content
)

type candidate struct {
	u    *url.URL
	kind candidateKind
	// variant names the transformation ("%s.bak") for reports and for
	// soft-404 baselines.
	variant string
	apply   func(name string) string
	orig    *httpx.Exchange // the page a copy is of
}

// Page copy variants: suffixes from editors, deployment tools, and habit.
var copySuffixes = []string{"~", ".bak", ".back", ".backup", ".old", ".orig", ".save", ".tmp", ".1", ".copy"}

// Extension replacements, for pages with an extension (index.php -> index.bak).
var replaceExts = []string{".bak", ".old"}

var archiveExts = []string{".zip", ".tar.gz", ".tgz", ".tar", ".rar", ".7z"}

// Root-level archive names, besides the target's host name.
var rootArchiveNames = []string{"backup", "backups", "site", "www", "web", "html", "public_html", "htdocs", "wwwroot"}

var dumpNames = []string{"backup.sql", "dump.sql", "database.sql", "db.sql", "data.sql"}

func (Backups) Run(ctx context.Context, env *engine.Env) error {
	cands := backupCandidates(env)
	if len(cands) > maxBackupCandidates {
		env.Note(fmt.Sprintf("checked %d of %d backup candidates (the limit); copies of some crawled pages "+
			"were not checked", maxBackupCandidates, len(cands)))
		cands = cands[:maxBackupCandidates]
	}
	env.Log.Debug("backup candidates", "count", len(cands))

	b := &backupRun{env: env, cache: map[string]*lazy{}}
	work := make(chan candidate)
	var wg sync.WaitGroup
	for range backupWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range work {
				b.test(ctx, c)
			}
		}()
	}
	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		work <- c
	}
	close(work)
	wg.Wait()
	return ctx.Err()
}

// backupCandidates derives candidate URLs from collected pages, deduplicated
// and in a deterministic order: site archives and dumps first, then archives
// of directories, then copies of pages, so the cap on candidates drops the
// least valuable ones.
func backupCandidates(env *engine.Env) []candidate {
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host}
	at := func(p string) *url.URL { return origin.ResolveReference(&url.URL{Path: p}) }
	seen := map[string]bool{}
	var site, dirArchives, copies []candidate
	addTo := func(list *[]candidate) func(candidate) {
		return func(c candidate) {
			if k := c.u.String(); !seen[k] {
				seen[k] = true
				*list = append(*list, c)
			}
		}
	}
	addCopy, addDir, addSite := addTo(&copies), addTo(&dirArchives), addTo(&site)

	dirs := map[string]bool{}
	pathsSeen := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		u := ex.Request.URL
		if !sameOrigin(env.Target, u) || ex.Response.StatusCode >= 400 || pathsSeen[u.Path] {
			continue
		}
		pathsSeen[u.Path] = true
		dir, name := path.Split(u.Path)
		for d := path.Clean(dir); d != "/" && d != "."; d = path.Dir(d) {
			dirs[d] = true // each ancestor directory, without trailing slash
		}
		if name == "" || staticExt.MatchString(name) {
			continue
		}
		file := func(variant string, kind candidateKind, apply func(string) string) {
			addCopy(candidate{u: at(dir + apply(name)), kind: kind, variant: variant, apply: apply, orig: ex})
		}
		for _, s := range copySuffixes {
			file("%s"+s, copyOf, func(n string) string { return n + s })
		}
		if ext := path.Ext(name); ext != "" && ext != name {
			for _, r := range replaceExts {
				file("%s(no ext)"+r, copyOf, func(n string) string { return strings.TrimSuffix(n, path.Ext(n)) + r })
			}
		}
		file("#%s#", copyOf, func(n string) string { return "#" + n + "#" })
		file(".%s.swp", swapOf, func(n string) string { return "." + n + ".swp" })
		file("%s.gz", archiveOf, func(n string) string { return n + ".gz" })
		file("%s.zip", archiveOf, func(n string) string { return n + ".zip" })
	}

	sortedDirs := make([]string, 0, len(dirs))
	for d := range dirs {
		sortedDirs = append(sortedDirs, d)
	}
	sort.Strings(sortedDirs)
	for _, d := range sortedDirs {
		for _, ext := range archiveExts {
			addDir(candidate{u: at(d + ext), kind: archiveOf, variant: "directory" + ext})
		}
	}
	names := append([]string{env.Target.Hostname()}, rootArchiveNames...)
	if h := env.Target.Hostname(); strings.Contains(h, ".") && net.ParseIP(h) == nil {
		names = append(names, strings.SplitN(strings.TrimPrefix(h, "www."), ".", 2)[0])
	}
	for _, n := range names {
		for _, ext := range archiveExts {
			addSite(candidate{u: at("/" + n + ext), kind: archiveOf, variant: "site" + ext})
		}
	}
	for _, n := range dumpNames {
		addSite(candidate{u: at("/" + n), kind: dumpOf, variant: "database dump"})
	}
	return append(append(site, dirArchives...), copies...)
}

type backupRun struct {
	env   *engine.Env
	mu    sync.Mutex
	cache map[string]*lazy
}

func (b *backupRun) test(ctx context.Context, c candidate) {
	ex, err := b.env.HTTP.Get(ctx, c.u.String())
	if err != nil || ex.Response.StatusCode != http.StatusOK || len(ex.Body) == 0 {
		return
	}
	switch c.kind {
	case archiveOf, swapOf:
		if format := signature(ex.Body); format != "" {
			rule := ruleBackupArchive
			if c.kind == swapOf {
				rule = ruleBackupSource
			}
			b.emit(rule, c, ex, map[string]string{"format": format}, true)
		}
	case dumpOf:
		if m := dumpMarker.Find(ex.Body); m != nil && !isHTML(ex) {
			b.emit(ruleBackupArchive, c, ex, map[string]string{"format": "sql", "marker": string(m)}, true)
		}
	case copyOf:
		b.testCopy(ctx, c, ex)
	}
}

func (b *backupRun) testCopy(ctx context.Context, c candidate, ex *httpx.Exchange) {
	name := path.Base(c.u.Path)
	// The page itself: the server ignored the suffix or executed the copy.
	if orig := b.original(ctx, c); orig.cmp != nil && orig.cmp.Same(ex, c.orig, name, path.Base(c.orig.Request.URL.Path)) {
		return
	}
	// The site's response for any name of this form (a soft 404).
	if bl := b.baseline(ctx, c); bl.cmp != nil && bl.cmp.Same(ex, bl.ex, name) {
		return
	}
	data := map[string]string{"original": c.orig.Request.URL.String()}
	if m := sourceMarker.Find(ex.Body); m != nil {
		data["marker"] = strings.TrimSpace(string(m))
		b.emit(ruleBackupSource, c, ex, data, true)
		return
	}
	b.emit(ruleBackupCopy, c, ex, data, false)
}

// lazy is a comparison baseline computed at most once.
type lazy struct {
	once sync.Once
	ex   *httpx.Exchange
	cmp  *inject.Comparer // nil if there is nothing to compare against
}

func (b *backupRun) cached(key string) *lazy {
	b.mu.Lock()
	defer b.mu.Unlock()
	l, ok := b.cache[key]
	if !ok {
		l = &lazy{}
		b.cache[key] = l
	}
	return l
}

// original refetches a candidate's page once, so its dynamic content
// (timestamps, tokens) is known when comparing a copy with it.
func (b *backupRun) original(ctx context.Context, c candidate) *lazy {
	l := b.cached("page|" + c.orig.Request.URL.String())
	l.once.Do(func() {
		if again, err := b.env.HTTP.Get(ctx, c.orig.Request.URL.String()); err == nil {
			l.cmp = inject.NewComparer(c.orig, again)
		}
	})
	return l
}

// baseline fetches, once per directory and form, two random names of the
// candidate's form (keeping the page's extension): the site's "not found"
// response when it does not use a 404 status.
func (b *backupRun) baseline(ctx context.Context, c candidate) *lazy {
	dir := path.Dir(c.u.Path)
	ext := path.Ext(path.Base(c.orig.Request.URL.Path))
	l := b.cached("soft404|" + dir + "|" + c.variant + "|" + ext)
	l.once.Do(func() {
		var exs []*httpx.Exchange
		var names []string
		for range 2 {
			name := c.apply(inject.Token(10) + ext)
			u := *c.u
			u.Path, u.RawPath = path.Join(dir, name), ""
			ex, err := b.env.HTTP.Get(ctx, u.String())
			if err != nil {
				return
			}
			exs, names = append(exs, ex), append(names, name)
		}
		if exs[0].Response.StatusCode == http.StatusOK {
			l.ex, l.cmp = exs[0], inject.NewComparer(exs[0], exs[1], names...)
		}
	})
	return l
}

func (b *backupRun) emit(rule string, c candidate, ex *httpx.Exchange, data map[string]string, certain bool) {
	ev := ex.Evidence()
	if c.kind == archiveOf || c.kind == swapOf {
		ev.Response.Body = "" // binary; the format and size describe it
	}
	data["variant"] = c.variant
	data["size"] = strconv.Itoa(len(ex.Body))
	if ex.Truncated {
		data["size"] = ">" + data["size"]
	}
	ev.Data = data
	conf := finding.ConfidenceFirm
	if certain {
		conf = finding.ConfidenceCertain
	}
	b.env.Emit(finding.Finding{
		RuleID:     rule,
		Confidence: conf,
		Location:   finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet},
		Key:        ex.Request.URL.Path,
		Evidence:   ev,
	})
}

// signature identifies archive and swap file formats by their magic bytes.
func signature(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("PK\x03\x04")), bytes.HasPrefix(b, []byte("PK\x05\x06")):
		return "zip"
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		return "gzip"
	case bytes.HasPrefix(b, []byte("Rar!\x1a\x07")):
		return "rar"
	case bytes.HasPrefix(b, []byte("7z\xbc\xaf\x27\x1c")):
		return "7z"
	case bytes.HasPrefix(b, []byte("b0VIM ")):
		return "vim-swap"
	case len(b) >= 262 && bytes.Equal(b[257:262], []byte("ustar")):
		return "tar"
	}
	return ""
}

// sourceMarker matches server-side code that a server would have executed,
// not served.
var sourceMarker = regexp.MustCompile(`(?m)<\?php|<%@\s*(?:Page|page|Control|Import|import|taglib|include)|<%=?\s|` +
	`<cf(?:query|set|include|component)\b|<jsp:|#!/usr/bin/(?:env\s+)?(?:perl|python|ruby|php)|` +
	`^\s*(?:use strict;|import (?:os|sys|java\.)|require_once|package [a-z]+;)`)

// dumpMarker matches the headers and statements of SQL dumps.
var dumpMarker = regexp.MustCompile(`-- MySQL dump|-- MariaDB dump|-- PostgreSQL database dump|` +
	`CREATE TABLE\s+\S+\s*\(|INSERT INTO\s+\S+\s+(?:\([^)]*\)\s*)?VALUES`)
