package apps

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(TomcatPartialPUT{}) }

const ruleTomcatPartialPUT = "app.tomcat.cve-2025-24813"

// maxSessionContexts bounds the applications tested.
const maxSessionContexts = 4

// sessionLifetime is the written session's maxInactiveInterval, in
// seconds: Tomcat expires it, and deletes its file, soon after.
const sessionLifetime = 60

// TomcatPartialPUT checks Tomcat for CVE-2025-24813 (9.0.0.M1-9.0.98,
// 10.1.0-M1-10.1.34, 11.0.0-M1-11.0.2): with writes enabled on the default
// servlet (readonly=false) and partial PUT on (the default), a PUT with
// Content-Range writes its body to a temporary file in the application's
// work directory named after the path, "/" turned to "." (/x/session
// becomes .x.session). With sessions stored in files there
// (PersistentManager with a FileStore, which uses that directory), a
// request with the session ID ".x" makes Tomcat deserialize the file: with
// a gadget on the classpath, code execution.
//
// The check writes a session, as the exploit does, that holds only what
// Tomcat's session format requires (times, flags, and its ID: Longs,
// Integers, Booleans, and a String, no attributes), then requests a page
// that starts a session for new visitors, with that ID. Tomcat sends no new
// session cookie only if it loaded the file: that proves attacker-written
// data is deserialized, without sending anything that could run. Control
// IDs with no file must get a new cookie, before and after. The written
// session lasts a minute: Tomcat then expires it and removes its file. A
// resource the PUT stores (where the directory exists) is deleted.
// Fixed releases give the temporary file a random name, so the session
// isn't found. Validated on 9.0.98, 10.1.34, and 11.0.2 and their fixes,
// and on each condition missing, in test/labs/tomcat.
type TomcatPartialPUT struct{}

func (TomcatPartialPUT) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.tomcat.partial-put",
		Name: "Tomcat partial PUT session deserialization (CVE-2025-24813)",
		Description: "On Java sites with pages that start sessions, writes an inert Tomcat session (no attributes) " +
			"with a partial PUT, then shows Tomcat loads it as the session of a request. Deletes the file the " +
			"PUT stores.",
		Phase:    engine.PhaseActive,
		Requires: []engine.Requirement{stack.Needs(stack.Language, "java")},
		// CVE-2025-24813: 9.0.0.M1-9.0.98, 10.1.0-M1-10.1.34,
		// 11.0.0-M1-11.0.2, and 8.5 (end of life); 10.0 (end of life) and
		// older lines aren't ruled out.
		Affects:       []engine.Affected{{Product: "apache_tomcat", Versions: []string{"<=9.0.98", "10.0 - 10.1.34", "11.0.0 - 11.0.2"}}},
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"apps", "tomcat", "rce", "deserialization"},
		Rules:         []string{ruleTomcatPartialPUT},
	}
}

// sessionPage is a page that sets the session cookie for a visitor without
// one, and the application's path (the cookie's).
type sessionPage struct {
	url, cookie, context string
}

// sessionPages finds, per application, a crawled page that started a
// Tomcat session (JSESSIONID) for the scan, which sent none.
func sessionPages(env *engine.Env) []sessionPage {
	var out []sessionPage
	seen := map[string]bool{}
	for _, ex := range pages(env) {
		if len(out) >= maxSessionContexts {
			break
		}
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode != http.StatusOK || !sameOrigin(env.Target, ex.Request.URL) {
			continue
		}
		c := sessionCookie(ex)
		if c == nil {
			continue
		}
		ctxPath := c.Path
		if ctxPath == "" {
			ctxPath = "/"
		}
		if !strings.HasSuffix(ctxPath, "/") {
			ctxPath += "/"
		}
		if seen[ctxPath] {
			continue
		}
		seen[ctxPath] = true
		out = append(out, sessionPage{url: ex.Request.URL.String(), cookie: c.Name, context: ctxPath})
	}
	return out
}

// sessionCookie is the JSESSIONID a response sets, if any.
func sessionCookie(ex *httpx.Exchange) *http.Cookie {
	for _, raw := range ex.Response.Header.Values("Set-Cookie") {
		if c, err := http.ParseSetCookie(raw); err == nil && strings.EqualFold(c.Name, "JSESSIONID") && c.Value != "" {
			return c
		}
	}
	return nil
}

func (TomcatPartialPUT) Run(ctx context.Context, env *engine.Env) error {
	for _, sp := range sessionPages(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f := testPartialPUT(ctx, env, sp); f != nil {
			env.Emit(*f)
			return nil
		}
	}
	return nil
}

// withSessionID requests the page with only the given session cookie (not
// the scan's own session).
func withSessionID(ctx context.Context, env *engine.Env, sp sessionPage, id string) (*httpx.Exchange, error) {
	req, err := http.NewRequestWithContext(httpx.WithSession(ctx, nil), http.MethodGet, sp.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cookie", sp.cookie+"="+id)
	return env.HTTP.Do(req)
}

func testPartialPUT(ctx context.Context, env *engine.Env, sp sessionPage) *finding.Finding {
	name := "yw" + strings.ToLower(inject.Letters(16))
	id := "." + name // the file the PUT writes is .<name>.session
	// The control: an ID with no session behind it gets a new one.
	control, err := withSessionID(ctx, env, sp, "."+"yw"+strings.ToLower(inject.Letters(16)))
	if err != nil || control.Response.StatusCode != http.StatusOK || sessionCookie(control) == nil {
		return nil
	}

	now := time.Now()
	if d, err := http.ParseTime(control.Response.Header.Get("Date")); err == nil {
		now = d // the server's clock decides whether the session has expired
	}
	data := tomcatSession(id, now, sessionLifetime)
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host}
	putURL := origin.ResolveReference(&url.URL{Path: sp.context + name + "/session"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(data))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(data)-1, len(data)))
	put, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	// A vulnerable Tomcat writes the temporary file before storing the
	// resource, which fails (409) when the directory doesn't exist: the
	// session is tested whatever the status. A stored resource is removed.
	if put.Response.StatusCode >= 200 && put.Response.StatusCode < 300 {
		defer cleanUpPartialPUT(ctx, env, putURL)
	}

	got, err := withSessionID(ctx, env, sp, id)
	if err != nil || got.Response.StatusCode != http.StatusOK || sessionCookie(got) != nil {
		return nil
	}
	// Once more, with a new control: the page must still start sessions.
	again, err := withSessionID(ctx, env, sp, "."+"yw"+strings.ToLower(inject.Letters(16)))
	if err != nil || sessionCookie(again) == nil {
		return nil
	}

	ev := got.Evidence()
	ev.Label = "The page with the written session's ID: no new session"
	ev.Data = map[string]string{
		"session_id": id,
		"written_with": "PUT " + putURL + " with Content-Range: bytes 0-" + fmt.Sprint(len(data)-1) + "/" +
			fmt.Sprint(len(data)),
		"session": "an inert Tomcat session: times, flags, and its ID (Long, Integer, Boolean, String), no attributes",
		"control": "a session ID with no file got a new session cookie, before and after",
	}
	ev.Related = []finding.Exchange{put.Exchange("The partial PUT"), control.Exchange("A session ID with no file")}
	return &finding.Finding{
		RuleID:     ruleTomcatPartialPUT,
		Confidence: finding.ConfidenceCertain,
		// The application, not the random name, so rescans match.
		Location: finding.Location{URL: origin.ResolveReference(&url.URL{Path: sp.context}).String(), Method: http.MethodPut,
			Parameter: "Content-Range", ParameterIn: "header"},
		Evidence: ev,
	}
}

// cleanUpPartialPUT deletes the resource the PUT stored under the
// application (the session file itself is in the work directory, out of
// reach), and notes when it may remain.
func cleanUpPartialPUT(ctx context.Context, env *engine.Env, u string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err == nil {
		if ex, err := env.HTTP.Do(req); err == nil && ex.Response.StatusCode >= 200 && ex.Response.StatusCode < 300 {
			return
		}
	}
	env.Note("the server accepted a partial PUT of a test file (" + u + ") and didn't accept its deletion; the file, " +
		"an inert session with no attributes, may remain")
}

// tomcatSession is what Tomcat's StandardSession.doReadObject reads, in
// Java serialization: creationTime, lastAccessedTime (Long),
// maxInactiveInterval (Integer), isNew, isValid (Boolean),
// thisAccessedTime (Long), the ID (String), and the number of attributes
// (Integer 0). Nothing but java.lang's boxed types and a string.
func tomcatSession(id string, now time.Time, maxInactive int32) []byte {
	var b bytes.Buffer
	u16 := func(v uint16) { _ = binary.Write(&b, binary.BigEndian, v) }
	utf := func(s string) { u16(uint16(min(len(s), 0xffff))); b.WriteString(s) }
	i64 := func(v int64) { _ = binary.Write(&b, binary.BigEndian, v) }
	i32 := func(v int32) { _ = binary.Write(&b, binary.BigEndian, v) }
	ref := func(h int32) { b.WriteByte(0x71); i32(0x7e0000 + h) } // TC_REFERENCE
	// classDesc writes a serializable class with one primitive field.
	classDesc := func(name string, uid int64, typ byte, field string) {
		b.WriteByte(0x72) // TC_CLASSDESC
		utf(name)
		i64(uid)
		b.WriteByte(0x02) // SC_SERIALIZABLE
		if field == "" {
			u16(0)
		} else {
			u16(1)
			b.WriteByte(typ)
			utf(field)
		}
		b.WriteByte(0x78) // TC_ENDBLOCKDATA
	}
	ms := now.UnixMilli()
	b.Write([]byte{0xac, 0xed, 0x00, 0x05})
	// Handles: 0 Long, 1 Number, 2 the first Long.
	b.WriteByte(0x73) // TC_OBJECT
	classDesc("java.lang.Long", 4290774380558885855, 'J', "value")
	classDesc("java.lang.Number", -8742448824652078965, 0, "")
	b.WriteByte(0x70) // TC_NULL: Number has no superclass to describe
	i64(ms)           // creationTime
	b.WriteByte(0x73) // 3
	ref(0)
	i64(ms) // lastAccessedTime
	// 4 Integer, 5 the Integer.
	b.WriteByte(0x73)
	classDesc("java.lang.Integer", 1360826667806852920, 'I', "value")
	ref(1)
	i32(maxInactive)
	// 6 Boolean, 7 the Boolean.
	b.WriteByte(0x73)
	classDesc("java.lang.Boolean", -3665804199014368530, 'Z', "value")
	b.WriteByte(0x70)
	b.WriteByte(0) // isNew
	b.WriteByte(0x73)
	ref(6)
	b.WriteByte(1) // isValid
	b.WriteByte(0x73)
	ref(0)
	i64(ms)           // thisAccessedTime
	b.WriteByte(0x74) // TC_STRING
	utf(id)
	b.WriteByte(0x73)
	ref(4)
	i32(0) // no attributes
	return b.Bytes()
}
