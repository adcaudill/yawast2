// Package htmlx extracts links and forms from HTML documents.
package htmlx

import (
	"bytes"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"

	"github.com/adcaudill/yawast2/internal/fieldrule"
)

// Field is a single form control.
type Field struct {
	Name  string
	Type  string // input type, or "textarea"/"select"
	Value string // the value submitted: a textarea's text, a select's selected (or first) option
	// Accept is a file input's accept attribute: the types it asks for
	// (image/*, .pdf), which the server may also be checking.
	Accept string
	// Autocomplete is the autocomplete attribute, lower case
	// (current-password, new-password, username).
	Autocomplete string
	// Label is what the page says the field is: its id, its <label> (by
	// for= or around it), placeholder, aria-label, and title.
	Label string
	// ReadOnly says the field can't be edited (readonly or disabled).
	ReadOnly bool
	// MaxLength is the maxlength attribute (0 if none).
	MaxLength int
	// Checked says a checkbox or radio button is checked: only checked
	// ones are submitted.
	Checked bool
	// Rule is what the field takes, as its attributes say: its range,
	// length, pattern, and, for a select, the values it offers.
	Rule fieldrule.Rule
	// Choice is the first option that says something, where a select stands
	// on one that doesn't (a blank, or "Choose..."), whatever its value:
	// Dolibarr's required lists start on a blank -1.
	Choice string
	// Multiple says a select takes several options, and Chosen holds the
	// values of those selected: with none, a browser sends nothing for it.
	Multiple bool
	Chosen   []string
}

// Form is an HTML form resolved against the page URL.
type Form struct {
	Action *url.URL
	Method string // upper-case; defaults to GET
	// MethodSet and ActionSet say the form has a method and an action
	// attribute: one with neither is usually submitted by a script, not by
	// the browser.
	MethodSet, ActionSet bool
	Enctype              string
	Fields               []Field
	// Labels describe what submitting the form does: the text and values
	// of its submit buttons (named or not), and the form's id, name,
	// class, title, and aria-label.
	Labels []string
	// PlainButtons are the labels of the submit buttons without a name,
	// which pressing sends nothing of.
	PlainButtons []string
	// Confirms says the form, or one of its submit buttons, asks for
	// confirmation before it is submitted (onsubmit or onclick calling
	// confirm(), or a data-confirm attribute).
	Confirms bool
	// Button says the form has a button, or a link, that sends it by a
	// script; OnSubmit, that a script runs before it is sent.
	Button, OnSubmit bool
}

// submits is code that sends a form.
var submits = regexp.MustCompile(`(?i)submit\b[^;]*\(`)

// Link is a link and what the page says about it.
type Link struct {
	URL *url.URL
	// Text is the link's text, title, and aria-label (anchors only).
	Text string
	// Confirms says following the link asks for confirmation first.
	Confirms bool
	// Anchor says the URL is a link to follow (a, area), not a resource the
	// page loads (script, img, link, iframe).
	Anchor bool
	// Scripted: only a string in the page's script names it.
	Scripted bool
}

// Parse returns the absolute links and forms found in body. Only http(s)
// links are returned; fragments are stripped.
func Parse(base *url.URL, body []byte) (links []*url.URL, forms []Form) {
	ls, forms := ParseLinks(base, body)
	links = make([]*url.URL, len(ls))
	for i, l := range ls {
		links[i] = l.URL
	}
	return links, forms
}

// ParseLinks is Parse, with what the page says about each link: its text,
// and whether it asks for confirmation. A URL linked more than once is
// listed once, with the texts of all its links.
func ParseLinks(base *url.URL, body []byte) (links []Link, forms []Form) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, nil
	}
	index := map[string]int{}
	addLink := func(ref, text string, confirms, anchor bool) {
		// An empty href is the page itself, already fetched: on an anchor
		// it's a script's control (Gitea's Sign Out is <a href=""
		// data-url="/user/logout">), and taking its text as the page's
		// would mark the page as signing out.
		if strings.TrimSpace(ref) == "" {
			return
		}
		u := resolve(base, ref)
		if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		u.Fragment, u.RawFragment = "", ""
		k := u.String()
		i, ok := index[k]
		if !ok {
			index[k] = len(links)
			links = append(links, Link{URL: u, Text: text, Confirms: confirms, Anchor: anchor})
			return
		}
		links[i].Anchor = links[i].Anchor || anchor
		if text != "" {
			links[i].Text = strings.TrimSpace(links[i].Text + " " + text)
		}
		links[i].Confirms = links[i].Confirms || confirms
	}

	addScripted := func(ref string) {
		if n := len(links); n < maxLinks {
			if addLink(ref, "", false, false); len(links) > n {
				links[n].Scripted = true
			}
		}
	}

	// <label for=id> texts, for the fields they name.
	labelFor := map[string]string{}
	var labels func(n *html.Node)
	labels = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "label" {
			if id, ok := attr(n, "for"); ok && id != "" {
				labelFor[id] = strings.TrimSpace(labelFor[id] + " " + textOf(n))
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			labels(c)
		}
	}
	labels(doc)

	var cur *Form
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			// Pages a script handler opens: popUp('cookie-input.php') (DVWA),
			// window.open('/help'), location = 'next.php'.
			for _, a := range n.Attr {
				if len(a.Key) > 2 && strings.HasPrefix(strings.ToLower(a.Key), "on") {
					for _, ref := range handlerPages(a.Val) {
						addLink(ref, textOf(n), asksConfirm(n), true)
					}
				}
			}
			// Where the page's own script sends the browser:
			// location.replace("start.htm") (NETGEAR's routers).
			if _, ok := attr(n, "src"); n.Data == "script" && !ok {
				for _, m := range scriptRedirect.FindAllStringSubmatch(rawText(n), 5) {
					for _, ref := range handlerPages(m[1]) {
						addLink(ref, "", false, true)
					}
				}
				// The pages a script lists, such as a menu it draws.
				for _, ref := range scriptPages(rawText(n)) {
					addScripted(ref)
				}
			}
			switch n.Data {
			case "a", "area":
				if cur != nil && n.Data == "a" {
					// A link in a form that sends it (OpenEMR's reports).
					click, _ := attr(n, "onclick")
					href, _ := attr(n, "href")
					cur.Button = cur.Button || submits.MatchString(click) || submits.MatchString(href) && strings.HasPrefix(strings.ToLower(href), "javascript:")
				}
				if v, ok := attr(n, "href"); ok {
					text := []string{textOf(n)}
					for _, k := range []string{"title", "aria-label", "alt"} {
						if v, ok := attr(n, k); ok {
							text = append(text, v)
						}
					}
					addLink(v, strings.TrimSpace(strings.Join(text, " ")), asksConfirm(n), true)
				}
			case "link":
				if v, ok := attr(n, "href"); ok {
					addLink(v, "", false, false)
				}
			case "script", "iframe", "frame", "img":
				if v, ok := attr(n, "src"); ok {
					addLink(v, "", false, false)
				}
			case "form":
				f := Form{Method: "GET", Action: base, Confirms: asksConfirm(n)}
				if v, ok := attr(n, "method"); ok && v != "" {
					f.Method, f.MethodSet = strings.ToUpper(v), true
				}
				if v, ok := attr(n, "action"); ok && v != "" {
					if u := resolve(base, v); u != nil {
						f.Action, f.ActionSet = u, true
					}
				}
				f.Enctype, _ = attr(n, "enctype")
				_, f.OnSubmit = attr(n, "onsubmit")
				for _, k := range []string{"id", "name", "class", "title", "aria-label"} {
					if v, ok := attr(n, k); ok && v != "" {
						f.Labels = append(f.Labels, v)
					}
				}
				prev := cur
				cur = &f
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c)
				}
				forms = append(forms, f)
				cur = prev
				return
			case "input", "textarea", "select", "button":
				if cur != nil {
					typ := n.Data
					if n.Data == "input" || n.Data == "button" {
						typ, _ = attr(n, "type")
						if typ == "" {
							typ = map[string]string{"input": "text", "button": "submit"}[n.Data]
						}
					}
					typ = strings.ToLower(strings.TrimSpace(typ))
					if n.Data == "input" && !inputTypes[typ] {
						typ = "text" // as a browser takes it (OpenEMR's type=entry)
					}
					val, valued := attr(n, "value")
					if !valued && (typ == "checkbox" || typ == "radio") {
						val = "on" // what a browser sends for one without a value
					}
					cur.Button = cur.Button || typ == "button"
					if typ == "submit" || typ == "image" {
						label := []string{val}
						if n.Data == "button" {
							label = append(label, textOf(n))
						}
						for _, k := range []string{"title", "aria-label", "alt"} {
							if v, ok := attr(n, k); ok {
								label = append(label, v)
							}
						}
						if l := strings.TrimSpace(strings.Join(label, " ")); l != "" {
							cur.Labels = append(cur.Labels, l)
							if name, _ := attr(n, "name"); name == "" {
								cur.PlainButtons = append(cur.PlainButtons, l)
							}
						}
						cur.Confirms = cur.Confirms || asksConfirm(n)
					}
					switch n.Data {
					case "textarea":
						val = rawText(n)
					case "select":
						val = selected(n)
					}
					_, checked := attr(n, "checked")
					if name, ok := attr(n, "name"); ok && name != "" {
						accept, _ := attr(n, "accept")
						auto, _ := attr(n, "autocomplete")
						_, ro := attr(n, "readonly")
						_, dis := attr(n, "disabled")
						ml, _ := attr(n, "maxlength")
						maxLen, _ := strconv.Atoi(strings.TrimSpace(ml))
						rule := fieldrule.FromAttrs(typ, func(k string) (string, bool) { return attr(n, k) })
						choice, multiple, chosen := "", false, []string(nil)
						if n.Data == "select" {
							if _, multiple = attr(n, "multiple"); multiple {
								chosen = allSelected(n)
							}
							rule.Options = options(n)
							choice = realChoice(n)
						}
						cur.Fields = append(cur.Fields, Field{Name: name, Type: typ, Value: val, Checked: checked, Accept: accept,
							Autocomplete: strings.ToLower(strings.TrimSpace(auto)), Label: fieldLabel(n, labelFor), ReadOnly: ro || dis,
							MaxLength: maxLen, Rule: rule, Choice: choice, Multiple: multiple, Chosen: chosen})
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return links, forms
}

// inputTypes are the types an input may have: any other is text.
var inputTypes = map[string]bool{"button": true, "checkbox": true, "color": true, "date": true, "datetime-local": true, "email": true,
	"file": true, "hidden": true, "image": true, "month": true, "number": true, "password": true, "radio": true, "range": true,
	"reset": true, "search": true, "submit": true, "tel": true, "text": true, "time": true, "url": true, "week": true}

// fieldLabel joins what the page says a field is: its id, its label (by
// for= or around it), placeholder, aria-label, and title.
func fieldLabel(n *html.Node, labelFor map[string]string) string {
	var parts []string
	if id, ok := attr(n, "id"); ok && id != "" {
		parts = append(parts, id, labelFor[id])
	}
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && p.Data == "label" {
			parts = append(parts, textOf(p))
			break
		}
		if p.Type == html.ElementNode && p.Data == "form" {
			break
		}
	}
	for _, k := range []string{"placeholder", "aria-label", "title"} {
		if v, ok := attr(n, k); ok {
			parts = append(parts, v)
		}
	}
	return strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
}

// rawText returns an element's text as is (a textarea's content).
func rawText(n *html.Node) string {
	var b strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.TextNode {
			b.WriteString(c.Data)
		}
	}
	return b.String()
}

// maxOptions bounds the options kept: a longer list (a country's towns)
// is one a script may be completing.
const maxOptions = 500

// options returns the values a select offers, those disabled left out.
func options(n *html.Node) []string {
	var out []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil && len(out) < maxOptions; c = c.NextSibling {
			if c.Type != html.ElementNode {
				continue
			}
			if _, off := attr(c, "disabled"); off {
				continue
			}
			if c.Data != "option" {
				walk(c) // optgroup
				continue
			}
			v, ok := attr(c, "value")
			if !ok {
				v = strings.TrimSpace(rawText(c))
			}
			out = append(out, v)
		}
	}
	walk(n)
	return out
}

// noChoice is the text of an option that stands for none.
var noChoice = regexp.MustCompile(`(?i)^[\s\x{a0}.\-\x{2013}\x{2014}]*$|^[\s\-]*(?:please )?(?:select|choose|pick)\b`)

// realChoice is the value of a select's first option that says something,
// where the one it stands on doesn't; "" otherwise.
func realChoice(n *html.Node) string {
	sel := selectedOption(n)
	if sel == nil || !noChoice.MatchString(rawText(sel)) {
		return ""
	}
	choice := ""
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil && choice == ""; c = c.NextSibling {
			if _, off := attr(c, "disabled"); off || c.Type != html.ElementNode {
				continue
			}
			if c.Data != "option" {
				walk(c)
				continue
			}
			if t := rawText(c); !noChoice.MatchString(t) {
				v, ok := attr(c, "value")
				if !ok {
					v = strings.TrimSpace(t)
				}
				choice = v
			}
		}
	}
	walk(n)
	return choice
}

// selected returns the value a select submits: its selected option's, or
// its first option's (an option's value is its text when it has no value
// attribute).
func selected(n *html.Node) string {
	sel := selectedOption(n)
	if sel == nil {
		return ""
	}
	if v, ok := attr(sel, "value"); ok {
		return v
	}
	return strings.TrimSpace(rawText(sel))
}

// allSelected returns the values of every selected option of a select.
func allSelected(n *html.Node) []string {
	var out []string
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		switch {
		case c.Type != html.ElementNode:
		case c.Data != "option":
			out = append(out, allSelected(c)...) // optgroup
		default:
			if _, ok := attr(c, "selected"); !ok {
				continue
			}
			v, ok := attr(c, "value")
			if !ok {
				v = strings.TrimSpace(rawText(c))
			}
			out = append(out, v)
		}
	}
	return out
}

func selectedOption(n *html.Node) *html.Node {
	var first, sel *html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if c.Type != html.ElementNode {
				continue
			}
			if c.Data == "option" {
				if first == nil {
					first = c
				}
				if _, ok := attr(c, "selected"); ok && sel == nil {
					sel = c
				}
				continue
			}
			walk(c) // optgroup
		}
	}
	walk(n)
	if sel == nil {
		sel = first
	}
	return sel
}

// textOf returns an element's text, whitespace collapsed, cut at 200
// characters.
func textOf(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if b.Len() > 400 {
			return
		}
		switch n.Type {
		case html.TextNode:
			b.WriteString(n.Data)
			b.WriteByte(' ')
		case html.ElementNode:
			if n.Data == "script" || n.Data == "style" {
				return
			}
			if n.Data == "img" {
				if v, ok := attr(n, "alt"); ok {
					b.WriteString(v + " ")
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	t := strings.Join(strings.Fields(b.String()), " ")
	if r := []rune(t); len(r) > 200 {
		t = string(r[:200])
	}
	return t
}

// asksConfirm reports an element that asks the user to confirm before
// acting: a confirm() call in an event handler, or the data-confirm
// attribute of Rails, Turbo, and similar libraries.
func asksConfirm(n *html.Node) bool {
	for _, a := range n.Attr {
		k := strings.ToLower(a.Key)
		switch {
		case k == "data-confirm" || k == "data-turbo-confirm" || k == "data-confirm-message" || k == "hx-confirm":
			return true
		case strings.HasPrefix(k, "on") && strings.Contains(a.Val, "confirm("):
			return true
		}
	}
	return false
}

// handlerPage is a quoted string in an event handler that is a page: a
// path from the root, or a file with a page's extension, with any query.
var handlerPage = regexp.MustCompile(`['"]((?:/[\w.~%/-]*|[\w.~%-]+(?:/[\w.~%-]+)*\.(?:php\d?|aspx?|jsp|jspx|do|action|cgi|pl|html?|shtml|cfm))(?:\?[^'"\s<>]*)?)['"]`)

// scriptRedirect is a script's assignment to location, or its replace or
// assign, given a quoted string and nothing more.
var scriptRedirect = regexp.MustCompile(`\blocation(?:(?:\.href)?\s*=|\.(?:replace|assign)\()\s*("[^"\n]*"|'[^'\n]*')\s*(?:[;)}\n]|$)`)

// maxLinks is the most links a page has before the pages its scripts list
// are left out.
const maxLinks = 2000

var (
	// scriptPage is a string in a script that names a server's page, by its
	// extension, or by the key of a JSON object that holds it: a menu the
	// script draws (OpenEMR's: {"label":"Reports","url":"\/interface\/x.php"}).
	scriptPage = regexp.MustCompile(`"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'`)
	pageName   = regexp.MustCompile(`^(?:\.{0,2}/)?(?:[\w.~-]+/)*[\w-]+\.(?:php\d?|phtml|aspx?|jspx?|do|action|cfm|cgi|pl)(?:\?.*)?$`)
	linkKey    = regexp.MustCompile(`(?i)"(?:url|href|link)"\s*:\s*$`)
	// sentBy is what comes before the address of a request the script
	// sends, which isn't a page to open: $.post("save.php"), url: "x.php".
	sentBy = regexp.MustCompile(`(?i)(?:\bpost|\bajax|\bfetch|\bbeacon|\bload|\bgetjson|\bget)\(\s*$|\burl\s*[:=]\s*$|\.open\([^)]*,\s*$|\baction\s*=\s*$`)
)

// scriptPages returns the pages a script's strings name.
func scriptPages(script string) []string {
	var out []string
	for _, m := range scriptPage.FindAllStringSubmatchIndex(script, 5000) {
		i := 2
		if m[i] < 0 {
			i = 4
		}
		ref := strings.ReplaceAll(script[m[i]:m[i+1]], `\/`, "/")
		if ref == "" || len(ref) > 300 || strings.ContainsAny(ref, " \t<>{}$\\*|^") {
			continue
		}
		// Built from more ("/item.php" + id), or compared with.
		before, after := script[max(0, m[0]-60):m[0]], strings.TrimLeft(script[m[1]:min(len(script), m[1]+10)], " ")
		if strings.HasPrefix(after, "+") && !strings.Contains(ref, "?") || strings.HasSuffix(strings.TrimRight(before, " "), "==") ||
			strings.HasSuffix(strings.TrimRight(before, " "), "!=") {
			continue
		}
		if linkKey.MatchString(before) && strings.HasPrefix(ref, "/") || pageName.MatchString(ref) && !sentBy.MatchString(before) {
			out = append(out, ref)
		}
	}
	return out
}

// handlerPages returns the pages an event handler's script names.
func handlerPages(script string) []string {
	var out []string
	for _, m := range handlerPage.FindAllStringSubmatch(script, 5) {
		if m[1] != "/" && !strings.HasPrefix(m[1], "//") {
			out = append(out, m[1])
		}
	}
	return out
}

func attr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return strings.TrimSpace(a.Val), true
		}
	}
	return "", false
}

func resolve(base *url.URL, ref string) *url.URL {
	r, err := url.Parse(ref)
	if err != nil {
		return nil
	}
	return base.ResolveReference(r)
}

// Title returns the text of the document's first <title> element, with
// whitespace collapsed, or "" if there is none. Long titles are cut at 200
// characters.
func Title(body []byte) string {
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return ""
		case html.StartTagToken:
			if name, _ := z.TagName(); string(name) != "title" {
				continue
			}
			if z.Next() != html.TextToken {
				return ""
			}
			t := strings.Join(strings.Fields(string(z.Text())), " ")
			if r := []rune(t); len(r) > 200 {
				t = string(r[:200])
			}
			return t
		}
	}
}
