package discovery

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/dsstore"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() {
	engine.Register(DSStore{})
	engine.Register(DSStore{Crawled: true})
}

const ruleDSStore = "http.files.ds-store"

const (
	// maxDSStoreFetches bounds the .DS_Store files requested by each check.
	maxDSStoreFetches = 50
	// maxDSStoreDepth bounds how many folders deep the search follows
	// folder entries below where it started.
	maxDSStoreDepth = 3
	// maxDSStoreNames bounds the names listed in a finding.
	maxDSStoreNames = 50
)

// DSStore finds macOS .DS_Store files and reads the file and folder names
// they record, which often include content nothing links to. It follows
// folder entries to their own .DS_Store files.
//
// It runs twice. Before the crawl (DSStore{}), it starts from the web root
// and seeds the crawler with every name found, so unlinked pages are
// analyzed and tested. After the crawl (DSStore{Crawled: true}), it checks
// the directories of crawled pages not already checked.
type DSStore struct {
	Crawled bool
}

func (d DSStore) Meta() engine.Meta {
	if d.Crawled {
		return engine.Meta{
			ID:   "discovery.ds-store.crawled",
			Name: ".DS_Store files in crawled directories",
			Description: "Requests .DS_Store in the directories of crawled pages (those not already checked) and " +
				"reads the names it lists.",
			Phase:         engine.PhaseActive,
			Intrusiveness: engine.Safe,
			Tags:          []string{"files", "disclosure"},
			Rules:         []string{ruleDSStore},
		}
	}
	return engine.Meta{
		ID:   "discovery.ds-store",
		Name: ".DS_Store files",
		Description: "Requests /.DS_Store, reads the file and folder names it lists, follows folders to their own " +
			".DS_Store files, and seeds the crawler with the names found.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Safe,
		Tags:          []string{"files", "disclosure"},
		Rules:         []string{ruleDSStore},
	}
}

type dsDir struct {
	path  string // ends in "/"
	depth int
}

func (d DSStore) Run(ctx context.Context, env *engine.Env) error {
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host}
	checked := map[string]bool{}
	for _, p := range engine.Slice(env.KB, facts.DSStoreChecked) {
		checked[p] = true
	}

	queue := []dsDir{{path: "/"}}
	if d.Crawled {
		queue = crawledDirs(env, checked)
	}
	var seeds []*url.URL
	var fetchedPaths []string
	fetches := 0
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := queue[0]
		queue = queue[1:]
		if checked[dir.path] {
			continue
		}
		if fetches >= maxDSStoreFetches {
			env.Note(fmt.Sprintf("checked %d directories for .DS_Store (the limit); %d more were not checked",
				maxDSStoreFetches, len(queue)+1))
			break
		}
		checked[dir.path] = true
		fetchedPaths = append(fetchedPaths, dir.path)
		fetches++

		ex, err := env.HTTP.Get(ctx, origin.ResolveReference(&url.URL{Path: dir.path + ".DS_Store"}).String())
		if err != nil || ex.Response.StatusCode != http.StatusOK || !bytes.HasPrefix(ex.Body, dsstore.Magic) {
			continue
		}
		entries, perr := dsstore.Parse(ex.Body)
		var names []string
		for _, e := range entries {
			if strings.ContainsAny(e.Name, "/\x00") {
				continue
			}
			name := e.Name
			if e.Dir {
				name += "/"
			}
			names = append(names, name)
			seeds = append(seeds, origin.ResolveReference(&url.URL{Path: dir.path + name}))
			// Follow folders, and names that may be folders (no extension).
			if (e.Dir || path.Ext(e.Name) == "") && dir.depth < maxDSStoreDepth {
				queue = append(queue, dsDir{path: dir.path + e.Name + "/", depth: dir.depth + 1})
			}
		}

		ev := ex.Evidence()
		ev.Response.Body = "" // binary; the names below are what it reveals
		data := map[string]string{"entries": strconv.Itoa(len(names))}
		if perr != nil {
			data["parse_error"] = perr.Error()
		}
		if len(names) > maxDSStoreNames {
			data["names"] = strings.Join(names[:maxDSStoreNames], ", ") + ", ..."
		} else if len(names) > 0 {
			data["names"] = strings.Join(names, ", ")
		}
		ev.Data = data
		env.Emit(finding.Finding{
			RuleID:     ruleDSStore,
			Confidence: finding.ConfidenceCertain,
			Location:   finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet},
			Key:        ex.Request.URL.Path,
			Evidence:   ev,
		})
	}

	engine.Append(env.KB, facts.DSStoreChecked, fetchedPaths...)
	if !d.Crawled {
		engine.Append(env.KB, facts.DSStoreURLs, seeds...)
	}
	return nil
}

// crawledDirs returns the target's root and the directories (and their
// ancestors) of collected pages, shallowest first, that have not been
// checked.
func crawledDirs(env *engine.Env, checked map[string]bool) []dsDir {
	dirs := map[string]bool{"/": true}
	for _, ex := range facts.SortedPages(env.KB) {
		u := ex.Request.URL
		if !sameOrigin(env.Target, u) {
			continue
		}
		for d := path.Dir(u.Path); d != "/" && d != "."; d = path.Dir(d) {
			dirs[d+"/"] = true
		}
		if strings.HasSuffix(u.Path, "/") {
			dirs[u.Path] = true
		}
	}
	var out []dsDir
	for d := range dirs {
		if !checked[d] {
			out = append(out, dsDir{path: d})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		di, dj := strings.Count(out[i].path, "/"), strings.Count(out[j].path, "/")
		if di != dj {
			return di < dj
		}
		return out[i].path < out[j].path
	})
	return out
}
