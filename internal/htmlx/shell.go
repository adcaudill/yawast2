package htmlx

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
)

// Shell describes whether a page is a client-rendered application shell:
// HTML that holds little but scripts and an empty element they render into,
// so its links and forms exist only after the scripts run.
type Shell struct {
	Needed  bool     // the page must be rendered to see its content
	Signals []string // why
}

// mountIDs are the ids of elements frameworks render into.
var mountIDs = map[string]string{
	"root": "React", "app": "Vue or similar", "__next": "Next.js", "__nuxt": "Nuxt", "___gatsby": "Gatsby",
	"q-app": "Quasar", "svelte": "Svelte", "main-app": "a JavaScript framework", "ember-app": "Ember",
}

// mountAttrs mark framework roots.
var mountAttrs = map[string]string{"ng-version": "Angular", "ng-app": "AngularJS", "data-reactroot": "React",
	"data-v-app": "Vue", "data-ng-app": "AngularJS"}

// ClientRendered reports whether body is an application shell: it has
// scripts, almost no text or links, and an empty framework mount element or
// a <noscript> asking for JavaScript. Pages rendered on the server (whose
// mount element already holds the content) are not shells.
func ClientRendered(body []byte) Shell {
	var s Shell
	z := html.NewTokenizer(bytes.NewReader(body))
	var (
		scripts, links, forms int
		text                  strings.Builder
		skip                  string // inside script/style/template/noscript
		noscriptText          strings.Builder
		openMount             string // a mount element just opened
		mountEmpty            bool
		mountName             string
	)
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			goto done
		case html.StartTagToken, html.SelfClosingTagToken:
			name, more := z.TagName()
			tag := string(name)
			attrs := map[string]string{}
			for more {
				var k, v []byte
				k, v, more = z.TagAttr()
				attrs[strings.ToLower(string(k))] = string(v)
			}
			switch tag {
			case "script":
				if attrs["src"] != "" || attrs["type"] == "module" {
					scripts++
				}
			case "a":
				if attrs["href"] != "" && !strings.HasPrefix(attrs["href"], "#") {
					links++
				}
			case "form":
				forms++
			}
			if openMount != "" {
				mountEmpty = false // the mount element has children
				openMount = ""
			}
			if fw, ok := mountIDs[attrs["id"]]; ok && mountName == "" {
				openMount, mountEmpty, mountName = tag, true, fw+" mount element #"+attrs["id"]
			}
			// A custom element the page's script defines and fills: Angular's
			// <app-root>, a web component's root.
			if strings.Contains(tag, "-") && mountName == "" {
				openMount, mountEmpty, mountName = tag, true, "custom element <"+tag+">"
			}
			for a, fw := range mountAttrs {
				if _, ok := attrs[a]; ok && mountName == "" {
					openMount, mountEmpty, mountName = tag, true, fw+" root ("+a+")"
				}
			}
			if tt == html.StartTagToken && (tag == "script" || tag == "style" || tag == "template" || tag == "noscript") && skip == "" {
				skip = tag
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if string(name) == skip {
				skip = ""
			}
			if string(name) == openMount {
				openMount = "" // closed with nothing inside but text (checked below)
			}
		case html.TextToken:
			t := strings.TrimSpace(string(z.Text()))
			if t == "" {
				continue
			}
			switch skip {
			case "noscript":
				noscriptText.WriteString(t + " ")
			case "":
				text.WriteString(t + " ")
				if openMount != "" {
					mountEmpty = false
				}
			}
		}
	}
done:
	if scripts == 0 {
		return s
	}
	textLen := len(strings.TrimSpace(text.String()))
	if mountName != "" && mountEmpty {
		s.Signals = append(s.Signals, "empty "+mountName)
	}
	if ns := strings.ToLower(noscriptText.String()); strings.Contains(ns, "javascript") {
		s.Signals = append(s.Signals, "<noscript> asks for JavaScript")
	}
	if len(s.Signals) == 0 || textLen > 400 || links > 3 || forms > 0 {
		s.Signals = nil
		return s
	}
	s.Needed = true
	return s
}
