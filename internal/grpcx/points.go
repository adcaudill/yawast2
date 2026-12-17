package grpcx

import (
	"fmt"
	"net/http"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/adcaudill/yawast2/internal/apisample"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// Safety is what calling a method may do.
type Safety int

// Safeties, from safest.
const (
	// ReadOnly: the idempotency_level option NO_SIDE_EFFECTS, or a name
	// that starts with a read verb (Get, List, Search, ...) and has no write
	// or delete verb. Called at every level.
	ReadOnly Safety = iota
	// Write: anything else that isn't Destructive. Called at the intrusive
	// level.
	Write
	// Destructive: a delete verb in the name (Delete, Remove, Purge, ...).
	// Never called unless --destructive.
	Destructive
)

func (s Safety) String() string {
	switch s {
	case ReadOnly:
		return "read-only"
	case Write:
		return "write"
	}
	return "destructive"
}

// Classify says what calling a method may do. gRPC services name methods
// for what they do far more consistently than other APIs (Google's API
// design guide: Get, List, Create, Update, Delete), so the name is trusted
// for reads; a method that says it has no side effects is too.
func Classify(m Method) Safety {
	destructive, write, read := apisample.Verbs(m.Name)
	switch {
	case destructive:
		return Destructive
	case write:
		return Write
	case m.NoSideEffects || read:
		return ReadOnly
	}
	return Write
}

// maxDepth bounds how deep a sample message's fields are filled in.
const maxDepth = 3

// Sample is a request message for a method: each scalar field set to a
// value its type and name suggest, nested messages filled in, one element
// in repeated fields, and only the first field of each oneof.
func Sample(md protoreflect.MessageDescriptor) *dynamicpb.Message {
	m := dynamicpb.NewMessage(md)
	fill(m, md, 0)
	return m
}

func fill(m *dynamicpb.Message, md protoreflect.MessageDescriptor, depth int) {
	oneofs := map[protoreflect.FullName]bool{}
	fields := md.Fields()
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		if oo := fd.ContainingOneof(); oo != nil && !oo.IsSynthetic() {
			if oneofs[oo.FullName()] {
				continue
			}
			oneofs[oo.FullName()] = true
		}
		if fd.IsMap() {
			continue
		}
		v, ok := sampleValue(m, fd, depth)
		if !ok {
			continue
		}
		if fd.IsList() {
			l := m.Mutable(fd).List()
			l.Append(v)
			continue
		}
		m.Set(fd, v)
	}
}

func sampleValue(m *dynamicpb.Message, fd protoreflect.FieldDescriptor, depth int) (protoreflect.Value, bool) {
	switch fd.Kind() {
	case protoreflect.StringKind:
		return protoreflect.ValueOfString(apisample.String(string(fd.Name()), "")), true
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(true), true
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return protoreflect.ValueOfInt32(1), true
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return protoreflect.ValueOfInt64(1), true
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return protoreflect.ValueOfUint32(1), true
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return protoreflect.ValueOfUint64(1), true
	case protoreflect.FloatKind:
		return protoreflect.ValueOfFloat32(1), true
	case protoreflect.DoubleKind:
		return protoreflect.ValueOfFloat64(1), true
	case protoreflect.EnumKind:
		vals := fd.Enum().Values()
		if vals.Len() > 1 {
			return protoreflect.ValueOfEnum(vals.Get(1).Number()), true
		}
		return protoreflect.Value{}, false
	case protoreflect.MessageKind, protoreflect.GroupKind:
		md := fd.Message()
		if depth >= maxDepth || strings.HasPrefix(string(md.FullName()), "google.protobuf.") {
			return protoreflect.Value{}, false
		}
		var sub protoreflect.Message
		if fd.IsList() {
			sub = m.Mutable(fd).List().NewElement().Message()
		} else {
			sub = m.NewField(fd).Message()
		}
		fill(sub.(*dynamicpb.Message), md, depth+1)
		return protoreflect.ValueOfMessage(sub), true
	}
	return protoreflect.Value{}, false // bytes
}

// stringField reports whether a JSON path (protojson's names, and list
// indexes) leads to a string field of md.
func stringField(md protoreflect.MessageDescriptor, path []any) bool {
	if len(path) == 0 {
		return false
	}
	name, ok := path[0].(string)
	if !ok {
		return false
	}
	fd := md.Fields().ByJSONName(name)
	if fd == nil {
		fd = md.Fields().ByName(protoreflect.Name(name))
	}
	if fd == nil {
		return false
	}
	rest := path[1:]
	if fd.IsList() && len(rest) > 0 {
		if _, idx := rest[0].(int); idx {
			rest = rest[1:]
		}
	}
	if len(rest) == 0 {
		return fd.Kind() == protoreflect.StringKind
	}
	return fd.Kind() == protoreflect.MessageKind && stringField(fd.Message(), rest)
}

// Points makes a method's string fields injection points: the sample
// message, as JSON with the payload in one field, encoded as protobuf when
// sent. A read-only method's points are read-only (tested at every level);
// others are tested at the intrusive level, through the safety filter;
// destructive ones get none unless destructive. Streaming methods get none.
func Points(c *Client, m Method, source string, destructive bool) []inject.Point {
	safety := Classify(m)
	if (safety == Destructive && !destructive) || m.ClientStream || m.ServerStream {
		return nil
	}
	js, err := protojson.Marshal(Sample(m.Input))
	if err != nil {
		return nil
	}
	input, output := m.Input, m.Output
	encode := func(j []byte) ([]byte, error) {
		msg := dynamicpb.NewMessage(input)
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(j, msg); err != nil {
			return nil, err
		}
		b, err := proto.Marshal(msg)
		if err != nil {
			return nil, err
		}
		return Frame(b), nil
	}
	decode := func(body []byte, resp *http.Response) []byte { return Render(output, body, resp) }
	var out []inject.Point
	for _, p := range inject.FromRequest("POST", c.URL(m.Full), "application/json", string(js), nil, source) {
		if p.Location != inject.LocJSON || !stringField(input, p.JSONPath) {
			continue
		}
		names := make([]string, len(p.JSONPath))
		for i, s := range p.JSONPath {
			names[i] = fmt.Sprint(s)
		}
		p.Name = m.Name + "." + strings.Join(names, ".")
		p.Header = c.Headers()
		p.Encode, p.Decode, p.HTTP2 = encode, decode, c.Protocol == Native
		p.ReadOnly = safety == ReadOnly
		if safety != ReadOnly {
			p.Operation = m.Full
		}
		p.Context = []string{m.Name, m.Service}
		out = append(out, p)
	}
	return out
}

// Render is a reply as text, for checks and evidence: its status, its
// message, and each message it holds as JSON (or, without a schema, its
// fields by number). A reply that isn't gRPC is returned as it is.
func Render(output protoreflect.MessageDescriptor, body []byte, resp *http.Response) []byte {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "application/grpc") && resp.Trailer.Get("Grpc-Status") == "" && resp.Header.Get("Grpc-Status") == "" {
		return body
	}
	r := ParseReply(&httpx.Exchange{Response: resp, Body: body})
	var b strings.Builder
	if r.Status.Known {
		fmt.Fprintf(&b, "grpc-status: %d %s\n", r.Status.Code, CodeName(r.Status.Code))
	}
	if r.Status.Message != "" {
		fmt.Fprintf(&b, "grpc-message: %s\n", r.Status.Message)
	}
	if len(r.Status.Details) > 0 {
		fmt.Fprintf(&b, "grpc-status-details: %s\n", Blackbox(r.Status.Details))
	}
	for _, m := range r.Messages {
		if output != nil {
			msg := dynamicpb.NewMessage(output)
			if proto.Unmarshal(m, msg) == nil {
				if j, err := protojson.Marshal(msg); err == nil {
					b.Write(j)
					b.WriteByte('\n')
					continue
				}
			}
		}
		b.WriteString(Blackbox(m))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
