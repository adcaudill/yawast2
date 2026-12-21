package htmlx

import (
	"bytes"
	"regexp"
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

// hashRoute is a link to a client-side route: #/contact, #!/about,
// start.mvc#lesson/Intro.lesson (a word, a slash, more).
var hashRoute = regexp.MustCompile(`#!?/?[A-Za-z][\w.-]*/[\w./-]+`)

// ClientRendered reports whether body is an application shell: it has
// scripts, almost no text or links, and an empty framework mount element or
// a <noscript> asking for JavaScript. Pages rendered on the server (whose
// mount element already holds the content) are not shells.
func ClientRendered(body []byte) Shell {
	var s Shell
	z := html.NewTokenizer(bytes.NewReader(body))
	var (
		scripts, links, forms int
		routeLinks            int // links to client-side routes (#/contact, #lesson/x)
		text                  strings.Builder
		skip                  string // inside script/style/template/noscript
		noscriptText          strings.Builder
		openMount             string // a mount element just opened
		mountEmpty            bool
		mountName             string
		emberConfig           bool // ember-cli's <meta name="app/config/environment">
		vueTemplate           bool // an in-page Vue template: :prop or v-directive attributes
		grpcWeb               bool // an inline script that makes gRPC-Web calls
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
				if hashRoute.MatchString(attrs["href"]) {
					routeLinks++
				}
			case "form":
				forms++
			case "meta":
				if strings.HasSuffix(attrs["name"], "/config/environment") {
					emberConfig = true
				}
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
			for k := range attrs {
				if (strings.HasPrefix(k, ":") && len(k) > 1) || strings.HasPrefix(k, "v-") {
					vueTemplate = true
				}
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
			if skip == "script" && strings.Contains(t, "application/grpc-web") {
				grpcWeb = true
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
	// A script that calls a gRPC-Web service fetches what the page shows:
	// its calls are found only in a browser.
	if grpcWeb {
		s.Signals = append(s.Signals, "gRPC-Web calls in its scripts")
		s.Needed = true
		return s
	}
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
	// An Ember app draws into <body> itself, with no mount element:
	// ember-cli's configuration in a <meta> says so (Ghost's admin).
	if emberConfig {
		s.Signals = append(s.Signals, "an Ember app's configuration")
	}
	// A mount element holding a loading screen until the script replaces
	// it (Paperless-ngx's <pngx-root>: a logo, "Paperless-ngx is
	// loading...", and a link to the docs should it never load).
	if mountName != "" && textLen < 400 && links <= 2 && forms == 0 && loadingWords.MatchString(text.String()) {
		s.Signals = append(s.Signals, "a loading screen in its "+mountName)
		s.Needed = true
		return s
	}
	// Nothing to show but its scripts: no links, no forms, next to no
	// text (a loading indicator).
	if textLen < 40 && links == 0 && forms == 0 {
		s.Signals = append(s.Signals, "nothing but scripts")
	}
	// An in-page Vue template (Wiki.js's <page :tags="...">, its content
	// in <template> slots) is compiled and drawn by the page's script, with
	// the navigation and the requests the page makes: however much text it
	// carries, only a browser sees them.
	if vueTemplate {
		s.Signals = append(s.Signals, "an in-page Vue template")
		s.Needed = true
		return s
	}
	// Links into client-side routes say the page's script draws the rest,
	// however much the page shows itself (WebGoat's start page: a header,
	// and a lesson menu its script loads).
	if routeLinks > 0 {
		s.Signals = append(s.Signals, "links to client-side routes")
		s.Needed = true
		return s
	}
	if len(s.Signals) == 0 || textLen > 400 || links > 3 || forms > 0 {
		s.Signals = nil
		return s
	}
	s.Needed = true
	return s
}

// loadingWords are what a loading screen says.
var loadingWords = regexp.MustCompile(`(?i)\bloading\b|please wait|is starting|starting up`)

// HashRoute reports whether a URL (or href) is a client-side route in its
// fragment: #/contact, #!/about, #lesson/Intro.lesson.
func HashRoute(u string) bool { return hashRoute.MatchString(u) }
