package deser

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// A parameter can take a serialized Java object without holding one: its
// value is empty in the form (WebGoat's insecure deserialization lesson,
// a token field). Parameters named for objects or tokens are sent two
// harmless objects (java.lang.Integer, java.lang.Long) and two streams
// that start as serialized data does and then aren't (base64, as forms
// carry binary). Only a server that deserializes tells them apart: one
// that decodes base64, or looks at the first bytes, answers both alike.
// The broken streams must be answered as a plain value is, and the two
// objects alike, so the difference is the object.

// objectParam names a parameter that may carry a serialized object.
var objectParam = regexp.MustCompile(`(?i)^(?:token|data|object|obj|state|serialized|serialised|payload|blob|bean|ser|session_?data)$|serial|object`)

var (
	// java.lang.Integer(10) and java.lang.Long(7), serialized.
	javaInteger, _ = hex.DecodeString("aced0005737200116a6176612e6c616e672e496e746567657212e2a0a4f781873802000149000576616c7565787200106a6176612e6c616e672e4e756d62657286ac951d0b94e08b02000078700000000a")
	javaLong, _    = hex.DecodeString("aced00057372000e6a6176612e6c616e672e4c6f6e673b8be490cc8f23df0200014a000576616c7565787200106a6176612e6c616e672e4e756d62657286ac951d0b94e08b02000078700000000000000007")
)

// javaParams probes the parameters named for objects for Java
// deserialization.
func javaParams(ctx context.Context, env *engine.Env, done map[string]bool) []finding.Finding {
	if ex, _ := stack.Of(env).Excludes(stack.Language, "java"); ex {
		return nil
	}
	var out []finding.Finding
	for ctx, p := range facts.EachPoint(ctx, env) {
		if ctx.Err() != nil {
			break
		}
		switch p.Location {
		case inject.LocQuery, inject.LocForm, inject.LocMultipart, inject.LocJSON:
		default:
			continue
		}
		if !objectParam.MatchString(p.Name) || !env.AllowsPoint(p) || done[p.Key()] {
			continue
		}
		if f := javaProbe(ctx, env, p); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

func javaProbe(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	send := func(v string) *httpx.Exchange {
		req, err := p.Build(ctx, v, inject.Replace)
		if err != nil {
			return nil
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	broken := func() string {
		return b64(append([]byte{0xac, 0xed, 0x00, 0x05}, []byte("yw"+strings.ToLower(inject.Letters(12)))...))
	}
	plain1, plain2 := "yw"+strings.ToLower(inject.Letters(10)), "yw"+strings.ToLower(inject.Letters(10))
	p1, p2 := send(plain1), send(plain2)
	if p1 == nil || p2 == nil {
		return nil
	}
	cmp := inject.NewComparer(p1, p2, plain1, plain2)
	if !cmp.Same(p1, p2, plain1, plain2) {
		return nil
	}
	var objs []*httpx.Exchange
	var sent []string
	for _, obj := range [][]byte{javaInteger, javaLong} {
		bad := broken()
		be, oe := send(bad), send(b64(obj))
		if be == nil || oe == nil {
			return nil
		}
		// The broken stream is a plain value to the server; the object
		// isn't.
		if !cmp.Same(be, p1, bad, plain1) || cmp.Same(oe, be, b64(obj), bad) {
			return nil
		}
		objs, sent = append(objs, oe), append(sent, b64(obj))
	}
	if !cmp.Same(objs[0], objs[1], sent...) {
		return nil
	}
	ev := objs[0].Evidence()
	ev.Payload = sent[0]
	ev.Data = map[string]string{"format": "Java serialization", "language": "Java", "encoding": "base64",
		"in": string(p.Location) + " " + p.Name, "technique": "the server deserialized an object the client sent",
		"shown": "two harmless objects (java.lang.Integer, java.lang.Long) were answered alike, and differently from " +
			"streams that start as serialized data does and then aren't, which were answered as a plain value is"}
	return &finding.Finding{RuleID: ruleConfirmed, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
		Evidence: ev}
}
