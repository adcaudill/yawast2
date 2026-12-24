package web

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PutWrite{}) }

// maxPutDirs bounds the directories a file is written to.
const maxPutDirs = 20

// uploadLike names directories that usually take files: tried first.
var uploadLike = regexp.MustCompile(`(?i)(?:^|/)(?:uploads?|files?|shared?|webdav|dav|incoming|public|media|documents?|attachments?|tmp|temp)/$`)

// PutWrite finds directories anyone can write files to with PUT (a WebDAV
// share, nginx's dav_methods, a servlet container's writable default
// servlet). In the target's directory, the root, and the directories of
// crawled pages (those named like uploads, files, or webdav first, then the
// shallowest, up to 20 in all), it PUTs a text file with a
// random name holding only "yawast" and a random string, and requests it:
// only a server that stored it serves that string back (servers that answer
// PUT with 201 or echo the body, but store nothing, aren't reported). The
// file is deleted, and a note says so when the server won't. Each writable
// directory is reported, but not those under one. Validated on
// nginx, Apache httpd, and Tomcat (writable, behind a password, and as
// shipped) in test/labs/put.
type PutWrite struct{}

func (PutWrite) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.put",
		Name: "Files written with PUT",
		Description: "PUTs a text file with a random name and content in the target's directory, the root, and " +
			"crawled directories, requests it to see whether it was stored, and deletes it.",
		Phase:         engine.PhaseActive,
		Writes:        true,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"methods", "deployment"},
		Rules:         []string{rulePutWritable},
	}
}

// putDirs are the directories to try: the target's, the root, then the
// crawled pages' (and their parents), shallowest first.
func putDirs(env *engine.Env) []string {
	seen := map[string]bool{}
	var first, rest []string
	add := func(list *[]string, d string) {
		if !strings.HasSuffix(d, "/") {
			d += "/"
		}
		if !seen[d] {
			seen[d] = true
			*list = append(*list, d)
		}
	}
	add(&first, facts.TargetDir(env))
	add(&first, "/")
	for _, ex := range pages(env) {
		u := ex.Request.URL
		if !sameHost(env.Target, u) {
			continue
		}
		for d := path.Dir(u.Path); d != "/" && d != "."; d = path.Dir(d) {
			add(&rest, d)
		}
	}
	sort.SliceStable(rest, func(i, j int) bool {
		if a, b := uploadLike.MatchString(rest[i]), uploadLike.MatchString(rest[j]); a != b {
			return a
		}
		if a, b := strings.Count(rest[i], "/"), strings.Count(rest[j], "/"); a != b {
			return a < b
		}
		return rest[i] < rest[j]
	})
	first = append(first, rest...)
	if len(first) > maxPutDirs {
		first = first[:maxPutDirs]
	}
	return first
}

func (PutWrite) Run(ctx context.Context, env *engine.Env) error {
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host}
	send := func(method, u, body string) *httpx.Exchange {
		req, err := http.NewRequestWithContext(ctx, method, u, strings.NewReader(body))
		if err != nil {
			return nil
		}
		if method == http.MethodPut {
			req.Header.Set("Content-Type", "text/plain")
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	var writable []string
	for _, dir := range putDirs(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Under a writable directory, a subdirectory adds nothing.
		if slices.ContainsFunc(writable, func(w string) bool { return strings.HasPrefix(dir, w) }) {
			continue
		}
		content := "yawast " + inject.Token(16)
		file := origin.ResolveReference(&url.URL{Path: dir + "yawast-" + strings.ToLower(inject.Letters(10)) + ".txt"}).String()
		put := send(http.MethodPut, file, content)
		if put == nil || put.Response.StatusCode < 200 || put.Response.StatusCode >= 300 {
			continue
		}
		got := send(http.MethodGet, file, "")
		stored := got != nil && strings.Contains(string(got.Body), content)
		del := send(http.MethodDelete, file, "")
		deleted := del != nil && del.Response.StatusCode >= 200 && del.Response.StatusCode < 300
		if !deleted {
			env.Note("the server accepted a PUT of a test file (" + file + ") but not its deletion; it holds only a random string")
		}
		if !stored {
			continue
		}
		writable = append(writable, dir)
		ev := got.Evidence()
		ev.Payload = content
		ev.Highlight = content
		ev.Label = "The file, requested after the PUT"
		ev.Data = map[string]string{"file": file, "put_status": put.Response.Status}
		if deleted {
			ev.Data["deleted"] = "yes"
		} else {
			ev.Data["deleted"] = "no: the server refused DELETE; the file holds only a random string"
		}
		ev.Related = []finding.Exchange{put.Exchange("The PUT")}
		env.Emit(finding.Finding{RuleID: rulePutWritable, Confidence: finding.ConfidenceCertain,
			// The directory, not the random name, so rescans match.
			Location: finding.Location{URL: origin.ResolveReference(&url.URL{Path: dir}).String(), Method: http.MethodPut},
			Evidence: ev})
	}
	return nil
}
