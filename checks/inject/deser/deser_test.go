package deser

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// Real objects, from the runtimes in test/labs/deserialization.
const (
	// .NET BinaryFormatter: lab.Cart{Owner: "alice", Items: ["widget"]}.
	dotnetCart = "AAEAAAD%2F%2F%2F%2F%2FAQAAAAAAAAAMAgAAADpsYWIsIFZlcnNpb249MS4wLjAuMCwgQ3VsdHVyZT1uZXV0cmFsLCBQdWJsaWNLZXlUb2tlbj1udWxsBQEAAAAEQ2FydAIAAAAWPE93bmVyPmtfX0JhY2tpbmdGaWVsZBY8SXRlbXM%2Ba19fQmFja2luZ0ZpZWxkAQN%2FU3lzdGVtLkNvbGxlY3Rpb25zLkdlbmVyaWMuTGlzdGAxW1tTeXN0ZW0uU3RyaW5nLCBtc2NvcmxpYiwgVmVyc2lvbj00LjAuMC4wLCBDdWx0dXJlPW5ldXRyYWwsIFB1YmxpY0tleVRva2VuPWI3N2E1YzU2MTkzNGUwODldXQIAAAAGAwAAAAVhbGljZQkEAAAABAQAAAB%2FU3lzdGVtLkNvbGxlY3Rpb25zLkdlbmVyaWMuTGlzdGAxW1tTeXN0ZW0uU3RyaW5nLCBtc2NvcmxpYiwgVmVyc2lvbj00LjAuMC4wLCBDdWx0dXJlPW5ldXRyYWwsIFB1YmxpY0tleVRva2VuPWI3N2E1YzU2MTkzNGUwODldXQMAAAAGX2l0ZW1zBV9zaXplCF92ZXJzaW9uBgAACAgJBQAAAAEAAAABAAAAEQUAAAAEAAAABgYAAAAGd2lkZ2V0DQML"
	rubyHash   = "04087b064922096e616d65063a06455449220a616c696365063b0054" // {"name"=>"alice"}
	pickle0    = "KGRwMApWbmFtZQpwMQpWYWxpY2UKcDIKcy4="                     // {'name': 'alice'}, protocol 0
	pickle3    = "gAN9cQBYBAAAAG5hbWVxAVgFAAAAYWxpY2VxAnMu"                 // protocol 3
	pickle4    = "gASVEwAAAAAAAAB9lIwEbmFtZZSMBWFsaWNllHMu"                 // protocol 4 (a frame)
	phpCart    = `a:1:{s:4:"name";s:5:"alice";}`
)

func TestDetect(t *testing.T) {
	gz := func(s string) string {
		return encoding{b64: base64.StdEncoding, gzip: true}.encode([]byte(s))
	}
	tests := []struct {
		in   string
		want format
		enc  string
	}{
		{shiroEmpty, fmtJava, "base64"},
		{strings.TrimRight(shiroEmpty, "="), fmtJava, "base64 (unpadded)"},
		{url.QueryEscape(shiroEmpty), fmtJava, "URL-encoded, base64"},
		{dotnetCart, fmtDotNetBF, "URL-encoded, base64"},
		{rubyHash, fmtRuby, "hex"},
		{pickle0, fmtPickle, "base64"},
		{pickle3, fmtPickle, "base64"},
		{pickle4, fmtPickle, "base64"},
		{url.QueryEscape(phpCart), fmtPHP, "URL-encoded"},
		{`O:4:"User":1:{s:4:"name";s:5:"alice";}`, fmtPHP, "as is"},
		{gz(phpCart), fmtPHP, "base64, gzip"},
		{`{"$type":"Lab.Cart, lab","Owner":"alice"}`, fmtJSONNet, "as is"},
		{`{"@type":"com.example.User","name":"alice"}`, fmtJavaJSON, "as is"},
		{`["java.util.ArrayList",["a"]]`, fmtJavaJSON, "as is"},
		{"!!python/object:__main__.User {name: alice}", fmtYAMLTagged, "as is"},
		{`{"name":"alice"}`, fmtJSON, "as is"},
		{base64.StdEncoding.EncodeToString([]byte(`{"name":"alice"}`)), fmtJSON, "as is"},
		// Not serialized objects.
		{"0408ab12cd34ef560789abcdef012345", "", ""},                  // a hex session ID starting 0408
		{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl", "", ""}, // a JWT
		{"s%3AyRxx.Ab12", "", ""},                                     // an Express signed session
		{"5ExRaWCIpthZglAnQVtnihGDwyEbWyAwzSjxyrz8LRJs", "", ""},
		{"alice", "", ""},
		{"[1,2,3]", "", ""},
	}
	for _, tt := range tests {
		v, ok := detect(tt.in)
		if tt.want == "" {
			if ok {
				t.Errorf("%.40s: found %s", tt.in, v.format)
			}
			continue
		}
		if !ok || v.format != tt.want {
			t.Errorf("%.40s: got %q, want %q", tt.in, v.format, tt.want)
			continue
		}
		// The base64 of a JSON object is reported as the JSON it holds.
		if tt.enc != "as is" || tt.want != fmtJSON {
			if got := v.enc.String(); got != tt.enc {
				t.Errorf("%.40s: encoding %q, want %q", tt.in, got, tt.enc)
			}
		}
		// Re-encoding the decoded object gives back the input.
		if !v.enc.gzip {
			if got := v.enc.encode(v.data); got != tt.in {
				t.Errorf("%.40s: re-encoded as %.40s", tt.in, got)
			}
		}
	}
}

func TestStructure(t *testing.T) {
	text := func(in string, f func(value) []span) []string {
		v, ok := detect(in)
		if !ok {
			t.Fatalf("%.40s: not detected", in)
		}
		var out []string
		for _, s := range f(v) {
			out = append(out, s.text(v.data))
		}
		return out
	}
	tests := []struct {
		name        string
		in          string
		data, types string
	}{
		{"java", shiroEmpty, "[Ljava/util/Map;]", "[org.apache.shiro.subject.SimplePrincipalCollection]"},
		{".NET", dotnetCart, "[alice widget]", "[Cart]"},
		{"ruby", rubyHash, "[name alice]", "[]"},
		{"pickle 3", pickle3, "[name alice]", "[]"},
		{"pickle 4", pickle4, "[name alice]", "[]"},
		{"php", `O:4:"User":1:{s:4:"name";s:5:"alice";}`, "[name alice]", "[User]"},
		{"json.net", `{"$type":"Lab.Cart, lab","Owner":"alice"}`, "[]", "[Cart]"},
	}
	for _, tt := range tests {
		if got := fmt.Sprint(text(tt.in, dataStrings)); got != tt.data {
			t.Errorf("%s: strings %s, want %s", tt.name, got, tt.data)
		}
		if got := fmt.Sprint(text(tt.in, typeNames)); got != tt.types {
			t.Errorf("%s: types %s, want %s", tt.name, got, tt.types)
		}
	}
}

func TestPicklePayloads(t *testing.T) {
	for _, in := range []string{pickle3, pickle4} {
		v, _ := detect(in)
		s := dataStrings(v)[1] // "alice"
		out := pickleUpper(v.data, s, "ywmarker")
		if !bytes.Contains(out, []byte("cbuiltins\ngetattr\ncbuiltins\nstr\n")) || bytes.Contains(out, []byte("alice")) {
			t.Errorf("%.12s: %q", in, out)
		}
		if out[1] == 4 { // the frame holds everything after it
			if n := binary.LittleEndian.Uint64(out[3:]); n != uint64(len(out)-11) { //nolint:gosec // a short test pickle
				t.Errorf("frame length %d, want %d", n, len(out)-11)
			}
		}
		sl := pickleSleep(v.data, 3)
		if !bytes.HasPrefix(sl[2:], []byte("ctime\nsleep\nK\x03\x85R0")) || !bytes.HasSuffix(sl, v.data[2:]) {
			t.Errorf("sleep: %q", sl)
		}
	}
	if pickleSleep([]byte("(dp0\n."), 3) != nil {
		t.Error("protocol 0: a sleep was added")
	}
}

func TestShiroEncrypt(t *testing.T) {
	key, _ := base64.StdEncoding.DecodeString(shiroKeys[0])
	empty, _ := base64.StdEncoding.DecodeString(shiroEmpty)
	for _, gcm := range []bool{false, true} {
		got, ok := shiroDecrypt(key, shiroEncrypt(key, empty, gcm), gcm)
		if !ok || !bytes.Equal(got, empty) {
			t.Errorf("gcm %v: %x", gcm, got)
		}
	}
}

// shiroDecrypt is Shiro's decryption, for the fake server.
func shiroDecrypt(key []byte, val string, gcm bool) ([]byte, bool) {
	d, err := base64.StdEncoding.DecodeString(val)
	if err != nil || len(d) < 32 {
		return nil, false
	}
	block, _ := aes.NewCipher(key)
	iv, ct := d[:16], d[16:]
	if gcm {
		g, _ := cipher.NewGCMWithNonceSize(block, 16)
		out, err := g.Open(nil, iv, ct, nil)
		return out, err == nil
	}
	if len(ct)%16 != 0 {
		return nil, false
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > 16 || !bytes.HasSuffix(out, bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, false
	}
	return out[:len(out)-pad], true
}

// phpName reads "name" from a PHP serialized array, as unserialize would:
// the length must match.
func phpName(s string) (string, bool) {
	m := regexp.MustCompile(`s:4:"name";s:(\d+):"([^"]*)";`).FindStringSubmatch(s)
	if m == nil || fmt.Sprint(len(m[2])) != m[1] {
		return "", false
	}
	return m[2], true
}

func TestCheck(t *testing.T) {
	javaPrefs := base64.StdEncoding.EncodeToString(mustB64(shiroEmpty))
	key, _ := base64.StdEncoding.DecodeString(shiroKeys[0])
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Add("Set-Cookie", "JSESSIONID=8E0A0C1D2B3C4D5E6F708192A3B4C5D6; Path=/; HttpOnly") // Shiro runs on Java
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	// Shiro on every page (the target's root is where the check looks).
	shiroed := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if c, err := r.Cookie("rememberMe"); err == nil {
				d, ok := shiroDecrypt(key, c.Value, false)
				if !ok || !bytes.HasPrefix(d, []byte{0xac, 0xed}) {
					w.Header().Add("Set-Cookie", "rememberMe=deleteMe; Path=/; Max-Age=0")
				}
			}
			h(w, r)
		}
	}
	mux.HandleFunc("/{$}", shiroed(func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<a href="/cart">cart</a> <a href="/signed">signed</a> <a href="/opaque">opaque</a>`)
	}))
	// unserialize()s its cookie, and shows the name.
	mux.HandleFunc("/cart", func(w http.ResponseWriter, r *http.Request) {
		name := "alice"
		if c, err := r.Cookie("cart"); err == nil {
			v, _ := url.QueryUnescape(c.Value)
			if n, ok := phpName(v); ok {
				name = n
			}
		} else {
			http.SetCookie(w, &http.Cookie{Name: "cart", Value: url.QueryEscape(phpCart), Path: "/"}) //nolint:gosec // a test fixture
		}
		page(w, "Hello "+name)
	})
	// The same cookie, used only as it was issued (as if signed).
	mux.HandleFunc("/signed", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("cart_signed"); err != nil {
			http.SetCookie(w, &http.Cookie{Name: "cart_signed", Value: url.QueryEscape(phpCart), Path: "/"}) //nolint:gosec // a test fixture
		}
		page(w, "Hello alice")
	})
	// A Java object it doesn't show.
	mux.HandleFunc("/opaque", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("prefs"); err != nil {
			http.SetCookie(w, &http.Cookie{Name: "prefs", Value: javaPrefs, Path: "/"}) //nolint:gosec // a test fixture
		}
		page(w, "Your preferences are saved")
	})
	// A JSON API with Jackson's default typing.
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		var doc map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &doc)
		for _, v := range doc {
			if a, ok := v.([]any); ok && len(a) == 2 {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, `{"message":"JSON parse error: Could not resolve type id '%v' into a subtype"}`, a[0])
				return
			}
		}
		fmt.Fprint(w, `{"ok":true}`)
	})
	// A JSON API with no types.
	mux.HandleFunc("/plain", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"ok":true}`) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	var pts []inject.Point
	for _, p := range []string{"/api", "/plain"} {
		u, _ := url.Parse(srv.URL + p)
		pts = append(pts, inject.FromRequest("POST", u, "application/json", `{"param":"hello"}`, nil, "test")...)
	}
	scan := func(level engine.Intrusiveness) map[string]string {
		rep := enginetest.Run(t, srv.URL+"/", level, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2},
			enginetest.Seed{Points: pts}, Check{})
		got := map[string]string{}
		for _, f := range rep.Findings {
			where := strings.TrimPrefix(f.Location.URL, srv.URL) + " " + f.Location.Parameter
			got[strings.TrimSpace(where)] = f.RuleID + " " + f.Confidence.String() + " " + f.Evidence.Data["technique"]
		}
		return got
	}
	want := map[string]string{
		"/ rememberMe":        ruleConfirmed + " certain the cookie's encryption key is a published one",
		"/cart cart":          ruleConfirmed + " certain the client's change to the object was used",
		"/signed cart_signed": ruleInput + " certain ",
		"/opaque prefs":       ruleInput + " certain ",
	}
	if got := scan(engine.Safe); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("safe: got  %v\nwant %v", got, want)
	}
	// POST bodies are sent at intrusive.
	want["/api"] = ruleConfirmed + " certain " + techLookup
	if got := scan(engine.Intrusive); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("intrusive: got  %v\nwant %v", got, want)
	}
}

func mustB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// fakeFastjson reads @type objects in the order they're written, as
// fastjson does. autoType off: it refuses classes not in its cache, and
// java.lang.Class puts its val in the cache (the 1.2.47 bypass) unless
// fixed. autoType on: it creates any real class.
func fakeFastjson(autoType, fixed bool) http.HandlerFunc {
	typed := regexp.MustCompile(`\{"@type":"([^"]+)"(?:,"val":"([^"]+)")?\}|\{"val":"([^"]+)","@type":"java.lang.Class"\}`)
	cache := map[string]bool{}
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		name := "hello"
		for _, m := range typed.FindAllStringSubmatch(string(b), -1) {
			class, val := m[1], m[2]
			if m[3] != "" {
				class, val = "java.lang.Class", m[3]
			}
			switch {
			case class == "java.lang.Class" && !autoType && !fixed:
				cache[val] = true
			case class == "java.lang.Class":
			case strings.HasPrefix(class, "yw."):
				if autoType {
					name = `{"@type":"` + class + `"}` // an unknown class: kept as JSON
					continue
				}
				fallthrough
			case !autoType && !cache[class]:
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, `{"message":"JSON parse error: autoType is not support. %s"}`, class)
				return
			default:
				name = class + "@1b6d3586"
			}
		}
		fmt.Fprintf(w, `{"age":20,"name":%q}`, name)
	}
}

func TestFastjson(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/fj24", fakeFastjson(true, false))
	mux.HandleFunc("/fj45", fakeFastjson(false, false))
	mux.HandleFunc("/fj83", fakeFastjson(false, true))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	var pts []inject.Point
	for _, p := range []string{"/fj24", "/fj45", "/fj83"} {
		u, _ := url.Parse(srv.URL + p)
		pts = append(pts, inject.FromRequest("POST", u, "application/json", `{"age":20,"name":"hello"}`, nil, "test")...)
	}
	scan := func() map[string]string {
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, enginetest.Seed{Points: pts}, Check{})
		got := map[string]string{}
		for _, f := range rep.Findings {
			got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data["format"] + ": " + f.Evidence.Highlight
		}
		return got
	}
	// Each scan shows the bypass with a class not yet in the cache.
	for i, class := range fastjsonBypass[:3] {
		want := map[string]string{
			"/fj24": "fastjson (autoType): " + fastjsonControl + "@",
			"/fj45": "fastjson (autoType bypass): " + class + "@",
		}
		if got := scan(); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("scan %d: got  %v\nwant %v", i, got, want)
		}
	}
}

// TestJavaParam: a token field that's empty in its form but deserialized
// (WebGoat's insecure deserialization lesson): a harmless object is
// answered differently from a broken stream, which is answered as plain
// text is. A server that only base64-decodes, or checks the first bytes,
// isn't reported.
func TestJavaParam(t *testing.T) {
	javaStream := func(b []byte) (valid, magic bool) {
		magic = len(b) >= 4 && b[0] == 0xac && b[1] == 0xed
		return magic && bytes.Contains(b, []byte("java.lang.")), magic
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /deserializing/task", func(w http.ResponseWriter, r *http.Request) {
		b, _ := base64.StdEncoding.DecodeString(r.PostFormValue("token"))
		if valid, _ := javaStream(b); valid {
			fmt.Fprint(w, `{"feedback":"That is not the VulnerableTaskHolder object."}`)
			return
		}
		fmt.Fprint(w, `{"feedback":"The serialization id does not match."}`)
	})
	mux.HandleFunc("POST /magic/task", func(w http.ResponseWriter, r *http.Request) {
		b, _ := base64.StdEncoding.DecodeString(r.PostFormValue("token"))
		if _, magic := javaStream(b); magic {
			fmt.Fprint(w, `{"feedback":"looks serialized"}`)
			return
		}
		fmt.Fprint(w, `{"feedback":"no"}`)
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><form method="post" action="/deserializing/task"><input name="token"><input type="submit"></form>
<form method="post" action="/magic/task"><input name="token"><input type="submit"></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5}, Check{})
	var got []string
	for _, f := range rep.Findings {
		got = append(got, strings.TrimPrefix(f.Location.URL, srv.URL)+" "+f.Location.Parameter+" "+f.RuleID)
	}
	if fmt.Sprint(got) != "[/deserializing/task token inject.deserialization]" {
		t.Errorf("findings: %v", got)
	}
}

// TestOOBLookups: with --oob, an XMLDecoder document (WebLogic's wls-wsat
// WorkContext, CVE-2017-10271) and an XML-RPC call (Apache XML-RPC's
// <serializable>, OFBiz's CVE-2020-9496) are given objects that look the
// out-of-band host up; servers that decode them do, the others don't.
func TestOOBLookups(t *testing.T) {
	getByName := regexp.MustCompile(`method="getByName"><string>([^<]+)</string>`)
	serializable := regexp.MustCompile(`<serializable xmlns="http://ws.apache.org/xmlrpc/namespaces/extensions">([^<]+)</serializable>`)
	host := regexp.MustCompile(`[a-z0-9]+\.oast\.test`)
	for _, vulnerable := range []bool{true, false} {
		oobSrv := oobtest.New()
		mux := http.NewServeMux()
		mux.HandleFunc("/wsat", func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if m := getByName.FindSubmatch(b); m != nil && vulnerable {
				oobSrv.HitAll(string(m[1]), "dns", "192.0.2.70")
			}
			fmt.Fprint(w, "<S:Envelope/>")
		})
		mux.HandleFunc("/xmlrpc", func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if m := serializable.FindSubmatch(b); m != nil && vulnerable {
				obj, _ := base64.StdEncoding.DecodeString(string(m[1]))
				if h := host.Find(obj); h != nil {
					oobSrv.HitAll(string(h), "dns", "192.0.2.71")
				}
			}
			fmt.Fprint(w, "<methodResponse/>")
		})
		srv := httptest.NewServer(mux)
		u1, _ := url.Parse(srv.URL + "/wsat")
		u2, _ := url.Parse(srv.URL + "/xmlrpc")
		pts := inject.FromRequest("POST", u1, "text/xml", `<Envelope><Header><WorkContext><java version="1.4.0" class="java.beans.XMLDecoder">`+
			`<string>lab</string></java></WorkContext></Header></Envelope>`, nil, "test")
		pts = append(pts, inject.FromRequest("POST", u2, "text/xml", `<?xml version="1.0"?><methodCall><methodName>ping</methodName>`+
			`<params><param><value><string>lab</string></value></param></params></methodCall>`, nil, "test")...)
		settings := engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, settings, enginetest.Seed{Points: pts}, Check{})
		srv.Close()
		got := map[string]bool{}
		for _, f := range rep.Findings {
			if f.RuleID == ruleConfirmed {
				got[strings.TrimPrefix(f.Location.URL, srv.URL)] = true
			}
		}
		if got["/wsat"] != vulnerable || got["/xmlrpc"] != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, got)
		}
	}
}

// TestXStreamOOB: with --oob, an XStream body's endpoint is sent the
// RegistryImpl_Stub chain naming the out-of-band host (CVE-2021-29505); an
// XStream that builds it looks the host up, and the finding is keyed apart
// from the structural one.
func TestXStreamOOB(t *testing.T) {
	registry := regexp.MustCompile(`<string>UnicastRef</string><string>([^<]+)</string>`)
	for _, vulnerable := range []bool{true, false} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if m := registry.FindSubmatch(b); m != nil && vulnerable {
				oobSrv.HitAll(string(m[1]), "dns", "192.0.2.72")
			}
			fmt.Fprint(w, "ok")
		}))
		u, _ := url.Parse(srv.URL + "/")
		pts := inject.FromRequest("POST", u, "application/xml", `<org.example.User><name>a</name></org.example.User>`, nil, "test")
		settings := engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, settings, enginetest.Seed{Points: pts}, Check{})
		srv.Close()
		got := false
		for _, f := range rep.Findings {
			if f.RuleID == ruleConfirmed && f.Key == "CVE-2021-29505" {
				got = true
			}
		}
		if got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
