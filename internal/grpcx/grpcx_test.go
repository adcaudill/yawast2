package grpcx

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/adcaudill/yawast2/internal/httpx"
)

const testProto = `syntax = "proto3";
package lab.v1;
message EchoRequest { string text = 1; Inner inner = 2; int32 count = 3; }
message Inner { string note = 1; }
message EchoReply { string text = 1; }
service Echo {
  rpc Say(EchoRequest) returns (EchoReply);
  rpc DeleteAll(EchoRequest) returns (EchoReply);
}
`

func compileTest(t *testing.T) []*descriptorpb.FileDescriptorProto {
	t.Helper()
	p := filepath.Join(t.TempDir(), "echo.proto")
	if err := os.WriteFile(p, []byte(testProto), 0o600); err != nil {
		t.Fatal(err)
	}
	fds, err := CompileProtos(context.Background(), []string{p})
	if err != nil {
		t.Fatal(err)
	}
	return fds
}

// fakeServer serves the Echo service, with reflection, as native gRPC
// (cleartext HTTP/2) and gRPC-Web (any HTTP version).
func fakeServer(t *testing.T, fds []*descriptorpb.FileDescriptorProto) *httptest.Server {
	t.Helper()
	s, err := FromFiles(fds)
	if err != nil {
		t.Fatal(err)
	}
	var say Method
	for _, m := range s.Methods {
		if m.Name == "Say" {
			say = m
		}
	}
	reply := func(w http.ResponseWriter, web bool, code int, msg string, out []byte) {
		ct := "application/grpc"
		if web {
			ct = "application/grpc-web+proto"
		}
		w.Header().Set("Content-Type", ct)
		if !web {
			w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		}
		w.WriteHeader(http.StatusOK)
		if out != nil {
			_, _ = w.Write(Frame(out))
		}
		if web {
			tr := fmt.Sprintf("grpc-status: %d\r\ngrpc-message: %s\r\n", code, msg)
			f := Frame([]byte(tr))
			f[0] = 0x80
			_, _ = w.Write(f)
			return
		}
		w.Header().Set("Grpc-Status", fmt.Sprint(code))
		w.Header().Set("Grpc-Message", msg)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		web := strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc-web")
		if !web && r.ProtoMajor != 2 {
			http.Error(w, "gRPC needs HTTP/2", http.StatusHTTPVersionNotSupported)
			return
		}
		b, _ := io.ReadAll(r.Body)
		msgs, _, _ := Unframe(b)
		switch r.URL.Path {
		case "/" + reflectV1 + "/ServerReflectionInfo":
			var out []byte
			for _, m := range msgs {
				var resp []byte
				forEachField(m, func(num protowire.Number, _ protowire.Type, v []byte) {
					switch num {
					case reqListServices:
						svc := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "lab.v1.Echo")
						list := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), svc)
						resp = protowire.AppendBytes(protowire.AppendTag(nil, respListServices, protowire.BytesType), list)
					case reqFileContainingSymbol:
						fd, _ := proto.Marshal(fds[0])
						inner := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), fd)
						resp = protowire.AppendBytes(protowire.AppendTag(nil, respFileDescriptor, protowire.BytesType), inner)
					}
				})
				out = append(out, Frame(resp)...)
			}
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status")
			_, _ = w.Write(out)
			w.Header().Set("Grpc-Status", "0")
		case "/lab.v1.Echo/Say":
			in := dynamicpb.NewMessage(say.Input)
			if len(msgs) == 0 || proto.Unmarshal(msgs[0], in) != nil {
				reply(w, web, InvalidArgument, "bad message", nil)
				return
			}
			text := in.Get(say.Input.Fields().ByName("text")).String()
			if strings.Contains(text, "'") {
				reply(w, web, Internal, "syntax error near "+text, nil)
				return
			}
			out := dynamicpb.NewMessage(say.Output)
			out.Set(say.Output.Fields().ByName("text"), protoreflectString("you said "+text))
			b, _ := proto.Marshal(out)
			reply(w, web, OK, "", b)
		default:
			reply(w, web, Unimplemented, "unknown method", nil)
		}
	}))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	return srv
}

func newDoer(t *testing.T) *httpx.Client {
	t.Helper()
	c, err := httpx.New(httpx.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNativeEndToEnd(t *testing.T) {
	t.Parallel()
	fds := compileTest(t)
	srv := fakeServer(t, fds)
	defer srv.Close()
	ctx := context.Background()
	d := newDoer(t)
	u, _ := url.Parse(srv.URL)
	c, _, err := Probe(ctx, d, u)
	if err != nil || c.Protocol != Native {
		t.Fatalf("probe %v %+v", err, c)
	}
	ref, err := c.Reflect(ctx)
	if err != nil || len(ref.Services) != 1 || len(ref.Files) != 1 {
		t.Fatalf("reflect %+v %v", ref, err)
	}
	s, err := FromFiles(ref.Files)
	if err != nil || len(s.Methods) != 2 {
		t.Fatalf("schema %+v %v", s, err)
	}
	var pts []string
	for _, m := range s.Methods {
		for _, p := range Points(c, m, "t", false) {
			pts = append(pts, p.Name)
			if p.Name != "Say.text" {
				continue
			}
			req, err := p.Build(ctx, "'yw", 1)
			if err != nil {
				t.Fatal(err)
			}
			ex, err := d.Do(req)
			if err != nil || !strings.Contains(string(ex.Body), "grpc-status: 13 INTERNAL") || !strings.Contains(string(ex.Body), "syntax error near test'yw") {
				t.Errorf("reply %q %v", ex.Body, err)
			}
		}
	}
	if strings.Join(pts, ",") != "Say.inner.note,Say.text" {
		t.Errorf("points %v (DeleteAll is destructive; count isn't text)", pts)
	}
}

func TestWebAndBlackbox(t *testing.T) {
	t.Parallel()
	srv := fakeServer(t, compileTest(t))
	defer srv.Close()
	ctx := context.Background()
	d := newDoer(t)
	u, _ := url.Parse(srv.URL)
	c := New(d, u, Web)
	// A captured gRPC-Web request, as the app's own script sent it (text
	// form): fuzzed without a schema.
	msg := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "hello")
	msg = protowire.AppendVarint(protowire.AppendTag(msg, 3, protowire.VarintType), 7)
	body := base64.StdEncoding.EncodeToString(Frame(msg))
	pts := BlackboxPoints(c, "/lab.v1.Echo/Say", []byte(body), "t", false)
	if len(pts) != 1 || pts[0].Name != "Say.#1" {
		t.Fatalf("points %+v", pts)
	}
	req, err := pts[0].Build(ctx, "marker", 1)
	if err != nil {
		t.Fatal(err)
	}
	ex, err := d.Do(req)
	if err != nil || !strings.Contains(string(ex.Body), "you said hellomarker") {
		t.Errorf("reply %q %v", ex.Body, err)
	}
	if BlackboxPoints(c, "/lab.v1.Echo/DeleteAll", []byte(body), "t", false) != nil {
		t.Error("points for a destructive method")
	}
}

func TestReplaceAt(t *testing.T) {
	t.Parallel()
	inner := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "deep")
	msg := protowire.AppendVarint(protowire.AppendTag(nil, 3, protowire.VarintType), 9)
	msg = protowire.AppendBytes(protowire.AppendTag(msg, 2, protowire.BytesType), inner)
	msg = protowire.AppendString(protowire.AppendTag(msg, 4, protowire.BytesType), "a")
	msg = protowire.AppendString(protowire.AppendTag(msg, 4, protowire.BytesType), "b")
	got, ok := replaceAt(msg, []any{"2", "1"}, "changed")
	if !ok || Blackbox(got) != `{"2":{"1":"changed"},"3":9,"4":["a","b"]}` {
		t.Errorf("%v %s", ok, Blackbox(got))
	}
	got, ok = replaceAt(msg, []any{"4", 1}, "B")
	if !ok || Blackbox(got) != `{"2":{"1":"deep"},"3":9,"4":["a","B"]}` {
		t.Errorf("%v %s", ok, Blackbox(got))
	}
}

func TestClassify(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]Safety{"GetNote": ReadOnly, "ListUsers": ReadOnly, "SearchNotes": ReadOnly,
		"CreateNote": Write, "UpdateUser": Write, "GetOrCreateSession": Write, "Ping": ReadOnly, "Frobnicate": Write,
		"DeleteNote": Destructive, "PurgeCache": Destructive} {
		if got := Classify(Method{Name: name}); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	if Classify(Method{Name: "Frobnicate", NoSideEffects: true}) != ReadOnly {
		t.Error("NO_SIDE_EFFECTS")
	}
}

func protoreflectString(s string) protoreflect.Value { return protoreflect.ValueOfString(s) }
