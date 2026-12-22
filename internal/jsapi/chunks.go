package jsapi

import (
	"net/url"
	"regexp"
	"strings"
)

// The scripts a bundle loads later: webpack's chunks, named in a map from
// chunk id to hash ({11:"5ada543d8439d319600a",...}[e]+".js"), and the
// modules an ES build imports (import("./Settings-4f2a1c.js"), Vite's
// __vite__mapDeps(["assets/Settings-4f2a1c.js"])). The code that calls an
// administrator's API, or a settings screen's, is often only in those.

// ChunkMap is a webpack chunk map: each chunk's id and hash, and the forms
// its file name may take (Forms(id, hash)), under Base (the bundle's public
// path, or the script's directory).
type ChunkMap struct {
	Base   *url.URL
	IDs    []string
	Hashes []string
	prefix string // a literal before the id ("static/js/")
	suffix string // after the hash (".js", ".chunk.js")
}

// Forms returns the file names chunk i of the map may have, most likely
// first: webpack's default ([id].[contenthash].js), and its common
// variants.
func (c ChunkMap) Forms(i int) []string {
	id, h := c.IDs[i], c.Hashes[i]
	sfx := c.suffix
	if sfx == "" {
		sfx = ".js"
	}
	return []string{
		c.prefix + id + "." + h + sfx,
		c.prefix + id + "-" + h + sfx,
		c.prefix + h + sfx,
		c.prefix + "chunk-" + id + "." + h + sfx,
	}
}

// URL returns chunk i's URL in a form (an index into Forms).
func (c ChunkMap) URL(i, form int) *url.URL {
	u, err := c.Base.Parse(c.Forms(i)[form])
	if err != nil {
		return nil
	}
	return u
}

var (
	chunkMapRx = regexp.MustCompile(`\{\s*(?:"?[\w-]+"?\s*:\s*"[0-9a-f]{6,32}"\s*,\s*){2,}"?[\w-]+"?\s*:\s*"[0-9a-f]{6,32}"\s*\}`)
	chunkPair  = regexp.MustCompile(`"?([\w-]+)"?\s*:\s*"([0-9a-f]{6,32})"`)
	// What follows the map: [e]+".js", [e]+".chunk.js".
	chunkAfter = regexp.MustCompile(`^\s*\[[\w$]+\]\s*\+\s*"([\w.-]*\.m?js)"`)
	// What precedes it: "static/js/"+e+"."+{...}, "static/js/"+({...}[e]||e)
	chunkBefore = regexp.MustCompile(`"([\w./-]*/)"\s*\+\s*\(?[\w$]*\s*\+?\s*"?[.-]?"?\s*\+?\s*$`)
	// A bundle's public path: n.p="/static/".
	publicPath = regexp.MustCompile(`\b[\w$]+\.p\s*=\s*"(/[^"]*)"`)
	// A module a script imports: import("./x.js"), from"./x.js", and the
	// file lists Vite keeps ("assets/x.js").
	importRef = regexp.MustCompile(`(?:\bimport\s*\(\s*|\bfrom\s*|\bimport\s*)["'` + "`" + `]((?:\.{1,2}/|/)[\w./@-]+\.m?js)["'` + "`" + `]`)
	viteDep   = regexp.MustCompile(`["']((?:assets|static|_app|_nuxt|build|dist)/[\w./@-]+\.m?js)["']`)
)

// maxChunks bounds the chunk ids read from one map, and maxImports the
// modules one script names.
const (
	maxChunks  = 400
	maxImports = 200
)

// Chunks returns the chunk maps in a script loaded from u, and the modules
// it imports, on u's host.
func Chunks(script []byte, u *url.URL) ([]ChunkMap, []*url.URL) {
	src := string(script)
	base := u
	if m := publicPath.FindStringSubmatch(src); m != nil {
		if b, err := u.Parse(m[1]); err == nil {
			base = b
		}
	}
	var maps []ChunkMap
	for _, m := range chunkMapRx.FindAllStringIndex(src, 8) {
		cm := ChunkMap{Base: base}
		for _, p := range chunkPair.FindAllStringSubmatch(src[m[0]:m[1]], maxChunks) {
			cm.IDs = append(cm.IDs, p[1])
			cm.Hashes = append(cm.Hashes, p[2])
		}
		if am := chunkAfter.FindStringSubmatch(src[m[1]:min(len(src), m[1]+80)]); am != nil {
			cm.suffix = am[1]
		} else {
			continue // a map of hashes that isn't one of file names
		}
		if bm := chunkBefore.FindStringSubmatch(src[max(0, m[0]-120):m[0]]); bm != nil {
			cm.prefix = bm[1]
		}
		maps = append(maps, cm)
	}
	seen := map[string]bool{}
	var imports []*url.URL
	add := func(ref string, from *url.URL) {
		if len(imports) >= maxImports {
			return
		}
		r, err := from.Parse(ref)
		if err != nil || !strings.EqualFold(r.Host, u.Host) || seen[r.String()] {
			return
		}
		seen[r.String()] = true
		imports = append(imports, r)
	}
	for _, m := range importRef.FindAllStringSubmatch(src, -1) {
		add(m[1], u)
	}
	root, _ := u.Parse("/")
	for _, m := range viteDep.FindAllStringSubmatch(src, -1) {
		add(m[1], root)
	}
	return maps, imports
}
