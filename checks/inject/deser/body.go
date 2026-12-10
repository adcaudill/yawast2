package deser

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Request bodies (JSON and XML, from an API description or the browser):
// sent whole, changed, to the request that carries them.

const (
	fmtXStream    format = "XStream XML (Java)"
	fmtXMLDecoder format = "java.beans.XMLDecoder XML"
)

var (
	// xstreamRoot is XStream's XML: the root element is a class's full name.
	xstreamRoot   = regexp.MustCompile(`^\s*(?:<\?xml[^>]*\?>\s*)?<((?:[a-z_][\w]*\.)+[A-Z][\w$]*)[\s/>]`)
	xmlDecoderDoc = regexp.MustCompile(`<java\s[^>]*version=|<object\s+class="`)
)

// sniffXML names the format of an XML body.
func sniffXML(d []byte) format {
	switch {
	case xmlDecoderDoc.Match(d):
		return fmtXMLDecoder
	case xstreamRoot.Match(d):
		return fmtXStream
	}
	return ""
}

// maxTypedFields bounds the JSON fields each typed-JSON probe is sent in.
const maxTypedFields = 6

// bodyCarriers are the JSON and XML request bodies the points belong to,
// one per request.
func bodyCarriers(env *engine.Env, seen map[string]bool) []carrier {
	var out []carrier
	for _, p := range facts.InjectionPoints(env) {
		var body []byte
		var ctype string
		var f format
		switch {
		case p.Location == inject.LocJSON && len(p.JSON) > 0:
			body, ctype, f = p.JSON, "application/json", sniff(p.JSON)
		case p.Location == inject.LocXML && len(p.XML) > 0:
			body, ctype, f = p.XML, p.XMLType, sniffXML(p.XML)
			if ctype == "" {
				ctype = "application/xml"
			}
		default:
			continue
		}
		key := "body " + p.Method + " " + p.URL.String()
		if f == "" || seen[key] || !env.AllowsPoint(p) {
			continue
		}
		seen[key] = true
		p := p
		out = append(out, carrier{
			where: "the request body", v: value{format: f, data: body},
			loc: finding.Location{URL: p.URL.String(), Method: p.Method, ParameterIn: string(p.Location)},
			send: func(ctx context.Context, val string) (*httpx.Exchange, error) {
				req, err := http.NewRequestWithContext(ctx, p.Method, p.URL.String(), strings.NewReader(val))
				if err != nil {
					return nil, err
				}
				for k, vs := range p.Header {
					req.Header[k] = append([]string(nil), vs...)
				}
				req.Header.Set("Content-Type", ctype)
				if req.Header.Get("Accept") == "" {
					req.Header.Set("Accept", ctype+", */*;q=0.8") // as an API client asks
				}
				return env.HTTP.Do(req)
			},
		})
	}
	return out
}

// typedJSON sends type names the JSON libraries read, as fields of a plain
// JSON body: Jackson's default typing (["type", value] and {"@class"}),
// Json.NET's TypeNameHandling ({"$type"}), and fastjson's autoType ({"@type"},
// in a field and at the root), each a random type that doesn't exist. An
// error that couldn't resolve it shows the library looks up types the
// client names. fastjson refusing it ("autoType is not support") is its
// protection working, and isn't reported.
func typedJSON(env *engine.Env, c carrier, send func([]byte) *httpx.Exchange) *finding.Finding {
	var doc map[string]any
	if json.Unmarshal(c.v.data, &doc) != nil {
		return nil
	}
	type probe struct {
		lib   string
		value func(rnd string) any
	}
	probes := []probe{
		{"Jackson (default typing)", func(r string) any { return []any{"yw." + r, map[string]any{}} }},
		{"Jackson (@class)", func(r string) any { return map[string]any{"@class": "yw." + r} }},
		{"Json.NET (TypeNameHandling)", func(r string) any { return map[string]any{"$type": "Yw." + r + ", Yw" + r} }},
		{"fastjson (autoType)", func(r string) any { return map[string]any{"@type": "yw." + r} }},
	}
	var fields []string
	for k := range doc {
		if len(fields) < maxTypedFields {
			fields = append(fields, k)
		}
	}
	// String fields first: they hold any object (as its text).
	sort.Slice(fields, func(i, j int) bool {
		_, si := doc[fields[i]].(string)
		_, sj := doc[fields[j]].(string)
		if si != sj {
			return si
		}
		return fields[i] < fields[j]
	})
	for i, pr := range probes {
		if i == len(probes)-1 { // fastjson: a real class, against a random one
			if f := fastjson(env, c, send, doc, fields); f != nil {
				return f
			}
		}
		for _, field := range fields {
			rnd := strings.ToLower(inject.Letters(10))
			changed := map[string]any{}
			for k, v := range doc {
				changed[k] = v
			}
			changed[field] = pr.value(rnd)
			b, _ := json.Marshal(changed)
			ex := send(b)
			if ex == nil {
				continue
			}
			if f := typedJSONVerdict(c, ex, pr.lib, field, rnd, b); f != nil {
				return f
			}
		}
	}
	// fastjson at the root: {"@type": "yw...", ...the fields}.
	rnd := strings.ToLower(inject.Letters(10))
	root, _ := json.Marshal(map[string]any{"@type": "yw." + rnd})
	b := root
	if rest := bytes.TrimSpace(c.v.data[bytes.IndexByte(c.v.data, '{')+1:]); len(rest) > 0 && rest[0] != '}' {
		b = append(append(root[:len(root)-1:len(root)-1], ','), rest...)
	}
	if ex := send(b); ex != nil {
		if f := typedJSONVerdict(c, ex, "fastjson (autoType)", "the root", rnd, b); f != nil {
			return f
		}
	}
	return nil
}

var (
	typeUnresolved = regexp.MustCompile(`(?i)Could not resolve type id '[^']*yw\.(\w+)|could not be resolved|` +
		`Could not load (?:assembly|type|file or assembly)|Type specified in JSON|ClassNotFoundException|CannotResolveClassException`)
	fastjsonRefused  = regexp.MustCompile(`autoType is not support|safeMode not support`)
	fastjsonNoChecks = regexp.MustCompile(`type not match`)
)

func typedJSONVerdict(c carrier, ex *httpx.Exchange, lib, field, rnd string, sent []byte) *finding.Finding {
	body := text(ex)
	switch {
	case fastjsonRefused.MatchString(body):
		return nil // fastjson refusing an unknown type: its autoType checks at work
	case typeUnresolved.MatchString(body) && strings.Contains(strings.ToLower(body), rnd):
		f := confirmed(c, ex, techLookup,
			fmt.Sprintf("%s: a random type (yw.%s) sent in %s is named in the server's error (%s): it looks up types the client names",
				lib, rnd, field, typeUnresolved.FindString(body)), string(sent))
		f.Evidence.Data["format"] = lib
		f.Evidence.Data["language"] = map[bool]string{true: ".NET", false: "Java"}[strings.HasPrefix(lib, "Json.NET")]
		f.Evidence.Highlight = rnd
		return f
	case strings.HasPrefix(lib, "fastjson") && field == "the root" && fastjsonNoChecks.MatchString(body):
		f := confirmed(c, ex, techLookup,
			fmt.Sprintf("fastjson answered a random @type (yw.%s) with \"type not match\", not \"autoType is not support\": "+
				"it resolves types without autoType's checks (1.2.24 and earlier)", rnd), string(sent))
		f.Confidence = finding.ConfidenceFirm
		f.Evidence.Data["format"] = lib
		f.Evidence.Data["language"] = "Java"
		f.Evidence.Data["cve"] = "CVE-2017-18349 (fastjson 1.2.24 and earlier)"
		return f
	}
	return nil
}

// Harmless classes for fastjson to create: not among the types it creates
// without autoType (so autoType refuses them), not on its deny list, and
// doing nothing as they're made. fastjsonControl is never put in fastjson's
// class cache; the others may be, one per scan, as the bypass is shown (it
// stays there until the server restarts, which does no harm: the cache only
// skips autoType's checks for classes in it, and these do nothing).
const fastjsonControl = "java.util.zip.CRC32"

var fastjsonBypass = []string{
	"java.util.zip.Adler32", "java.util.Random", "java.util.Observable", "java.util.IntSummaryStatistics",
	"java.util.LongSummaryStatistics", "java.util.DoubleSummaryStatistics",
	"java.util.concurrent.atomic.LongAdder", "java.util.concurrent.atomic.DoubleAdder",
}

// typeNotFound is a deserializer saying it couldn't find a type the client
// named.
var typeNotFound = regexp.MustCompile(`(?i)autotype|ClassNotFoundException|class ?not ?found|type not match|can ?not resolve|InvalidTypeIdException|could not resolve type id`)

// fastjson sends {"@type": "java.util.zip.CRC32"} in a field. Created, where
// a random type that doesn't exist isn't, it shows autoType on: fastjson
// creates the classes clients name (1.2.24 and earlier, or turned on).
// Refused ("autoType is not support"), a class still refused alone is sent
// after {"@type":"java.lang.Class","val": the class} in another field: the
// 1.2.25-1.2.47 bypass puts it in fastjson's cache, past autoType's checks.
// Created then, with CRC32 still refused, the bypass works.
func fastjson(env *engine.Env, c carrier, send func([]byte) *httpx.Exchange, doc map[string]any, fields []string) *finding.Finding {
	with := func(field, class string, prime bool) ([]byte, *httpx.Exchange) {
		m := map[string]any{}
		for k, x := range doc {
			m[k] = x
		}
		m[field] = map[string]any{"@type": class}
		b, _ := json.Marshal(m)
		if prime { // first: fastjson reads in order
			p, _ := json.Marshal(map[string]any{"@type": "java.lang.Class", "val": class})
			b = append([]byte(`{"yw`+strings.ToLower(inject.Letters(6))+`":`+string(p)+","), b[1:]...)
		}
		return b, send(b)
	}
	refused := func(ex *httpx.Exchange) bool { return ex != nil && fastjsonRefused.MatchString(text(ex)) }
	works := func(ex *httpx.Exchange) bool { return ex != nil && ex.Response.StatusCode < 400 && !refused(ex) }
	created := func(ex *httpx.Exchange, class string) bool { return strings.Contains(text(ex), class+"@") }
	for _, field := range fields {
		sent, ex := with(field, fastjsonControl, false)
		switch {
		case refused(ex):
			tried := 0
			for _, class := range fastjsonBypass {
				if _, alone := with(field, class, false); !refused(alone) {
					continue // already in the cache (an earlier scan), or not refused here
				}
				tried++
				sent2, primed := with(field, class, true)
				if refused(primed) {
					return nil // the bypass doesn't work (1.2.48 and later)
				}
				if !works(primed) {
					break // created, but this field can't hold it: the next field
				}
				if _, still := with(field, fastjsonControl, false); !refused(still) {
					return nil
				}
				f := confirmed(c, primed, techLookup,
					fmt.Sprintf("fastjson refused %s in %s (\"autoType is not support\"), and created it once java.lang.Class had "+
						"loaded it, while still refusing %s: autoType's checks are bypassed (fastjson 1.2.25 to 1.2.47)",
						class, field, fastjsonControl), string(sent2))
				f.Evidence.Data["format"] = "fastjson (autoType bypass)"
				f.Evidence.Data["language"] = "Java"
				f.Evidence.Data["note"] = class + " stays in fastjson's class cache until the server restarts (harmless: it does nothing)"
				f.Evidence.Related = []finding.Exchange{ex.Exchange("Another class alone: refused (" + string(sent) + ")")}
				if created(primed, class) {
					f.Evidence.Highlight = class + "@"
				}
				return f
			}
			if tried == 0 {
				env.Note("fastjson refuses types clients name (autoType off), and already creates every class yawast " +
					"would show its 1.2.25-1.2.47 bypass with: an earlier scan cached them (a restart clears them)")
				return nil
			}
		case works(ex):
			_, bogus := with(field, "yw."+strings.ToLower(inject.Letters(10)), false)
			if bogus == nil || bogus.Response.StatusCode < 400 && (!created(ex, fastjsonControl) || created(bogus, "yw.")) {
				continue
			}
			// Without the class shown as created, a random type refused only
			// counts when the refusal says it looked the type up, twice: a
			// server error now and then under load says nothing.
			if !created(ex, fastjsonControl) {
				_, bogus2 := with(field, "yw."+strings.ToLower(inject.Letters(10)), false)
				if !typeNotFound.MatchString(text(bogus)) || bogus2 == nil || !typeNotFound.MatchString(text(bogus2)) {
					continue
				}
			}
			if _, again := with(field, fastjsonControl, false); !works(again) {
				continue
			}
			f := confirmed(c, ex, techLookup,
				fmt.Sprintf("{\"@type\": %q} in %s was created, where a random type that doesn't exist wasn't: "+
					"fastjson creates the classes clients name, autoType on (1.2.24 and earlier, or turned on)",
					fastjsonControl, field), string(sent))
			f.Evidence.Data["format"] = "fastjson (autoType)"
			f.Evidence.Data["language"] = "Java"
			f.Evidence.Related = []finding.Exchange{bogus.Exchange("A random type: not created")}
			if created(ex, fastjsonControl) {
				f.Evidence.Highlight = fastjsonControl + "@"
			}
			return f
		}
	}
	return nil
}

// xmlClassName is the root class of an XStream or XMLDecoder body.
func xmlClassName(c carrier) string {
	switch c.v.format {
	case fmtXStream:
		if m := xstreamRoot.FindSubmatch(c.v.data); m != nil {
			return string(m[1])
		}
	case fmtXMLDecoder:
		if m := regexp.MustCompile(`<object\s+class="([\w$.]+)"`).FindSubmatch(c.v.data); m != nil {
			return string(m[1])
		}
	}
	return ""
}

// xmlText is a text value of an XML body, for the control.
var xmlText = regexp.MustCompile(`>([A-Za-z0-9 _.-]{3,})<`)

// text is a response body with HTML entities decoded (an error page
// escapes the quotes around a type's name).
func text(ex *httpx.Exchange) string { return html.UnescapeString(string(ex.Body)) }
