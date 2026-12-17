package web

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/knownkeys"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ViewState{}) }

const (
	ruleViewStateNoMAC   = "http.viewstate.no-mac"
	ruleJSFStateUnsigned = "http.viewstate.jsf-unencrypted"
	ruleViewStateKnown   = "http.viewstate.known-key"
)

// viewStateGenerator is a page's __VIEWSTATEGENERATOR, either attribute
// order.
var viewStateGenerator = regexp.MustCompile(`(?i)name="__VIEWSTATEGENERATOR"[^>]*?value="([0-9a-f]{8})"|value="([0-9a-f]{8})"[^>]*?name="__VIEWSTATEGENERATOR"`)

// ViewState reads the state ASP.NET WebForms and JavaServer Faces put in
// pages' forms, as served, for state a client can forge: a crafted state
// is deserialized by the server, which runs code with a gadget.
//
//   - ASP.NET __VIEWSTATE (unencrypted: "FF 01"): parsed as Microsoft's
//     ObjectStateFormatter writes it; nothing after the object means no MAC
//     (EnableViewStateMac off, which .NET 4.5.2 and later no longer allow
//     unless a registry setting turns the MAC off), and 20 to 64 bytes
//     after it are the MAC. Mono pads its state with zeros, the MAC after
//     them: zeros at the end mean none. A MAC is checked against
//     machineKeys known to be used (internal/knownkeys), in legacy and
//     4.5 modes, with the page's __VIEWSTATEGENERATOR and path: one that
//     verifies means anyone can forge a state the server runs.
//   - JSF javax.faces.ViewState / jakarta.faces.ViewState: a value that
//     decodes (after gunzip, if compressed) to a Java serialized object
//     ("AC ED 00 05") is client-side state, neither encrypted nor signed:
//     MyFaces with USE_ENCRYPTION off, or Mojarra before 2.2 without
//     ClientStateSavingPassword.
//
// Encrypted state, and JSF's server-side state IDs, aren't reported.
// Validated on ASP.NET WebForms under Mono (with and without a MAC, and
// encrypted), MyFaces 2.2 and Mojarra 2.1 and 2.2 (client-side state with
// and without encryption, and server-side) in test/labs/viewstate.
type ViewState struct{}

func (ViewState) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.viewstate",
		Name: "ViewState without a MAC or with a known key, and unencrypted JSF state",
		Description: "Decodes the ASP.NET __VIEWSTATE and JSF ViewState in pages' forms and reports state a " +
			"client could forge: ASP.NET's without a MAC, or with a MAC made with a machineKey known to be used " +
			"(verified offline), and JSF's client-side state as a plain Java serialized object.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"deserialization", "aspnet", "java"},
		Rules:         []string{ruleViewStateNoMAC, ruleViewStateKnown, ruleJSFStateUnsigned},
	}
}

// stateField matches a hidden input carrying a ViewState, in either
// attribute order; group 1 or 4 is the name, 2 or 3 the value.
var stateField = regexp.MustCompile(`(?is)<input\b[^>]*?\bname\s*=\s*["']?(__VIEWSTATE|javax\.faces\.ViewState|jakarta\.faces\.ViewState)["'\s>][^>]*?\bvalue\s*=\s*["']([^"']*)["']` +
	`|<input\b[^>]*?\bvalue\s*=\s*["']([^"']*)["'][^>]*?\bname\s*=\s*["']?(__VIEWSTATE|javax\.faces\.ViewState|jakarta\.faces\.ViewState)["'\s>]`)

type stateValue struct{ name, value string }

func stateValues(body []byte) []stateValue {
	var out []stateValue
	for _, m := range stateField.FindAllSubmatch(body, -1) {
		if len(m[1]) > 0 {
			out = append(out, stateValue{string(m[1]), string(m[2])})
		} else {
			out = append(out, stateValue{string(m[4]), string(m[3])})
		}
	}
	return out
}

func decodeState(v string) []byte {
	v = strings.TrimSpace(htmlUnescape(v))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if d, err := enc.DecodeString(v); err == nil {
			return d
		}
	}
	return nil
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&#43;", "+", "&#x2B;", "+", "&#47;", "/", "&#x2F;", "/", "&#61;", "=", "&#x3D;", "=", "&amp;", "&").Replace(s)
}

func (ViewState) Run(ctx context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	for _, ex := range pages(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !isHTML(ex) {
			continue
		}
		for _, sv := range stateValues(ex.Body) {
			if seen[sv.name+" "+ex.Request.URL.Path] {
				continue
			}
			var f *finding.Finding
			if sv.name == "__VIEWSTATE" {
				f = aspNetState(ex, sv.value)
			} else {
				f = jsfState(ex, sv.name, sv.value)
			}
			if f != nil {
				seen[sv.name+" "+ex.Request.URL.Path] = true
				env.Emit(*f)
			}
		}
	}
	return nil
}

// macLengths are the MACs ASP.NET appends: HMACSHA1, SHA256, SHA384,
// SHA512.
var macLengths = map[int]bool{20: true, 32: true, 48: true, 64: true}

func aspNetState(ex *httpx.Exchange, value string) *finding.Finding {
	d := decodeState(value)
	if len(d) < 3 || d[0] != 0xff || d[1] != 0x01 {
		return nil // encrypted, or not a ViewState
	}
	var how string
	conf := finding.ConfidenceCertain
	end, err := parseObjectState(d)
	switch {
	case err == nil && end == len(d):
		how = "the serialized state ends at the last byte: no MAC follows it"
	case err == nil && macLengths[len(d)-end]:
		return knownViewStateKey(ex, d, len(d)-end) // a MAC: is its key known?
	default:
		// Not Microsoft's layout (Mono's tokens differ: its first is
		// often a one-byte token in Microsoft's): Mono pads the state with
		// zeros and puts the MAC after them, so zeros at the end mean none.
		trimmed := bytes.TrimRight(d, "\x00")
		if len(d)-len(trimmed) < 8 {
			return nil
		}
		how = "Mono's state padding (zeros) runs to the last byte: no MAC follows it"
		conf = finding.ConfidenceFirm
	}
	ev := ex.Evidence()
	ev.Highlight = "__VIEWSTATE"
	ev.Data = map[string]string{"field": "__VIEWSTATE", "decoded_bytes": strconv.Itoa(len(d)), "shown": how}
	return &finding.Finding{RuleID: ruleViewStateNoMAC, Confidence: conf,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method, Parameter: "__VIEWSTATE", ParameterIn: "body-form"},
		Evidence: ev}
}

// knownViewStateKey reports a ViewState MAC made with a known machineKey.
func knownViewStateKey(ex *httpx.Exchange, state []byte, macLen int) *finding.Finding {
	gen := ""
	if m := viewStateGenerator.FindSubmatch(ex.Body); m != nil {
		gen = string(m[1]) + string(m[2])
	}
	k, mode, ok := knownkeys.ViewStateKey(state, macLen, knownkeys.ViewStatePage{Generator: gen, Path: ex.Request.URL.Path})
	if !ok {
		return nil
	}
	ev := ex.Evidence()
	ev.Highlight = "__VIEWSTATE"
	ev.Data = map[string]string{"field": "__VIEWSTATE", "validation_key": k.Validation, "decryption_key": k.Decryption,
		"key_source": k.Source, "verified": mode, "generator": gen}
	return &finding.Finding{RuleID: ruleViewStateKnown, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method, Parameter: "__VIEWSTATE", ParameterIn: "body-form"},
		Evidence: ev}
}

func jsfState(ex *httpx.Exchange, name, value string) *finding.Finding {
	d := decodeState(value)
	compressed := false
	if bytes.HasPrefix(d, []byte{0x1f, 0x8b}) {
		if zr, err := gzip.NewReader(bytes.NewReader(d)); err == nil {
			if u, err := io.ReadAll(io.LimitReader(zr, 1<<20)); err == nil {
				d, compressed = u, true
			}
		}
	}
	if !bytes.HasPrefix(d, []byte{0xac, 0xed, 0x00, 0x05}) {
		return nil
	}
	ev := ex.Evidence()
	ev.Highlight = name
	ev.Data = map[string]string{"field": name, "shown": "the state decodes to a Java serialized object (AC ED 00 05)"}
	if compressed {
		ev.Data["shown"] = "the state is gzip, which decompresses to a Java serialized object (AC ED 00 05)"
	}
	return &finding.Finding{RuleID: ruleJSFStateUnsigned, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method, Parameter: name, ParameterIn: "body-form"},
		Evidence: ev}
}

// errState is a state Microsoft's ObjectStateFormatter wouldn't have
// written.
var errState = errors.New("not an ObjectStateFormatter stream")

// parseObjectState parses d (after the FF 01 header) as one object in
// Microsoft's ObjectStateFormatter format, and returns where it ends.
func parseObjectState(d []byte) (int, error) {
	p := &osParser{d: d, i: 2}
	if err := p.object(0); err != nil {
		return 0, err
	}
	return p.i, nil
}

type osParser struct {
	d []byte
	i int
}

func (p *osParser) byte() (byte, error) {
	if p.i >= len(p.d) {
		return 0, errState
	}
	b := p.d[p.i]
	p.i++
	return b, nil
}

func (p *osParser) skip(n int) error {
	if n < 0 || p.i+n > len(p.d) {
		return errState
	}
	p.i += n
	return nil
}

// int7 reads a 7-bit encoded integer (BinaryReader.Read7BitEncodedInt).
func (p *osParser) int7() (int, error) {
	n, shift := 0, 0
	for {
		b, err := p.byte()
		if err != nil || shift > 28 {
			return 0, errState
		}
		n |= int(b&0x7f) << shift
		if b&0x80 == 0 {
			return n, nil
		}
		shift += 7
	}
}

func (p *osParser) str() error {
	n, err := p.int7()
	if err != nil {
		return err
	}
	return p.skip(n)
}

// typeRef reads a type: added by name (41, 42) or referenced (43).
func (p *osParser) typeRef() error {
	t, err := p.byte()
	if err != nil {
		return err
	}
	switch t {
	case 41, 42:
		return p.str()
	case 43:
		_, err := p.int7()
		return err
	}
	return errState
}

// objects reads n objects.
func (p *osParser) objects(n, depth int) error {
	if n < 0 || n > len(p.d) {
		return errState
	}
	for range n {
		if err := p.object(depth + 1); err != nil {
			return err
		}
	}
	return nil
}

func (p *osParser) object(depth int) error {
	if depth > 64 {
		return errState
	}
	t, err := p.byte()
	if err != nil {
		return err
	}
	switch t {
	case 1: // Int16
		return p.skip(2)
	case 2, 10: // Int32, KnownColor
		_, err := p.int7()
		return err
	case 3, 31: // Byte, IndexedString (a table index)
		return p.skip(1)
	case 4: // Char (UTF-8)
		b, err := p.byte()
		if err != nil {
			return err
		}
		switch {
		case b < 0x80:
			return nil
		case b>>5 == 0x6:
			return p.skip(1)
		case b>>4 == 0xe:
			return p.skip(2)
		case b>>3 == 0x1e:
			return p.skip(3)
		}
		return errState
	case 5, 30: // String, IndexedStringAdd
		return p.str()
	case 6, 7: // DateTime, Double
		return p.skip(8)
	case 8, 9: // Single, Color
		return p.skip(4)
	case 11: // IntEnum
		if err := p.typeRef(); err != nil {
			return err
		}
		_, err := p.int7()
		return err
	case 12, 28, 100, 101, 102, 103, 104: // EmptyColor, EmptyUnit, Null, EmptyString, ZeroInt32, True, False
		return nil
	case 15: // Pair
		return p.objects(2, depth)
	case 16: // Triplet
		return p.objects(3, depth)
	case 20: // Array
		if err := p.typeRef(); err != nil {
			return err
		}
		n, err := p.int7()
		if err != nil {
			return err
		}
		return p.objects(n, depth)
	case 21: // StringArray
		n, err := p.int7()
		if err != nil || n > len(p.d) {
			return errState
		}
		for range n {
			if err := p.str(); err != nil {
				return err
			}
		}
		return nil
	case 22: // ArrayList
		n, err := p.int7()
		if err != nil {
			return err
		}
		return p.objects(n, depth)
	case 23, 24: // Hashtable, HybridDictionary
		n, err := p.int7()
		if err != nil {
			return err
		}
		return p.objects(2*n, depth)
	case 25: // Type
		return p.typeRef()
	case 27: // Unit
		return p.skip(12)
	case 40: // StringFormatted
		if err := p.typeRef(); err != nil {
			return err
		}
		return p.str()
	case 50: // BinarySerialized
		n, err := p.int7()
		if err != nil {
			return err
		}
		return p.skip(n)
	case 60: // SparseArray
		if err := p.typeRef(); err != nil {
			return err
		}
		if _, err := p.int7(); err != nil {
			return err
		}
		n, err := p.int7()
		if err != nil || n > len(p.d) {
			return errState
		}
		for range n {
			if _, err := p.int7(); err != nil {
				return err
			}
			if err := p.object(depth + 1); err != nil {
				return err
			}
		}
		return nil
	}
	return errState
}
