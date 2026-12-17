package jsonrpc

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]Safety{"eth_getBalance": ReadOnly, "aria2.getVersion": ReadOnly, "notes.search": ReadOnly,
		"system.listMethods": ReadOnly, "eth_sendTransaction": Write, "aria2.addUri": Write, "admin_addPeer": Write,
		"notes.delete": Destructive, "aria2.remove": Destructive, "version": Write, "debug_traceTransaction": Write} {
		if got := Classify(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

func TestParseAndFromBody(t *testing.T) {
	t.Parallel()
	r, ok := Parse([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`))
	if !ok || !r.V2 || !r.NotFound() || r.Ran() {
		t.Errorf("not found: %+v", r)
	}
	r, ok = Parse([]byte(`{"result":null,"error":"Unauthorized","id":1}`)) // 1.0, a string error
	if !ok || r.V2 || !r.Refused() {
		t.Errorf("1.0 refusal: %+v", r)
	}
	if _, ok := Parse([]byte(`{"status":"ok"}`)); ok {
		t.Error("not JSON-RPC, parsed")
	}
	m, ok := FromBody(`{"jsonrpc":"2.0","id":7,"method":"reports.lookup","params":{"term":"q","limit":5}}`)
	if !ok || m.Name != "reports.lookup" || !m.ByName || len(m.Params) != 2 {
		t.Errorf("captured %+v", m)
	}
	if Looks(`{"query":"x"}`) {
		t.Error("a plain JSON body taken for JSON-RPC")
	}
}

func TestPointsAndDiscover(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var msg struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(b, &msg)
		w.Header().Set("Content-Type", "application/json")
		switch msg.Method {
		case "rpc.discover":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"openrpc":"1.2.6","methods":[
			 {"name":"notes.search","paramStructure":"by-name","params":[{"name":"query","schema":{"type":"string"}},{"name":"limit","schema":{"type":"integer"}}]},
			 {"name":"notes.find","params":[{"name":"text","schema":{"type":"string"}}]},
			 {"name":"notes.delete","params":[{"name":"id","schema":{"type":"string"}}]}]}}`))
		case "notes.search", "notes.find":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":` + string(msg.Params) + `}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`))
		}
	}))
	defer srv.Close()
	d, _ := httpx.New(httpx.DefaultOptions())
	u, _ := url.Parse(srv.URL + "/rpc")
	ctx := context.Background()
	c, _, err := Probe(ctx, d, u)
	if err != nil {
		t.Fatal(err)
	}
	disc := c.Discover(ctx)
	if disc == nil || disc.Source != "rpc.discover" || len(disc.Methods) != 3 {
		t.Fatalf("discovery %+v", disc)
	}
	var names []string
	for _, m := range disc.Methods {
		for _, p := range Points(c, m, "t", false) {
			names = append(names, p.Name)
			req, err := p.Build(ctx, "marker-x", 0)
			if err != nil {
				t.Fatal(err)
			}
			ex, err := d.Do(req)
			if err != nil || !strings.Contains(string(ex.Body), "marker-x") || !p.ReadOnly {
				t.Errorf("%s: %s %v (read-only %v)", p.Name, ex.Body, err, p.ReadOnly)
			}
		}
	}
	if strings.Join(names, ",") != "notes.search.query,notes.find.text" {
		t.Errorf("points %v (by name, by position; notes.delete is destructive; limit isn't text)", names)
	}
}
