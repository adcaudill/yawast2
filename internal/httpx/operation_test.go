package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestOperationBudget: each RPC write operation (sharing one path) gets the
// budget to itself, counted by calls that succeeded, never exceeded by
// calls in flight; failed calls and other requests aren't counted.
func TestOperationBudget(t *testing.T) {
	t.Parallel()
	var served sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := r.URL.Query().Get("op")
		n, _ := served.LoadOrStore(op, new(atomic.Int32))
		n.(*atomic.Int32).Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch op {
		case "fails":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad"}}`))
		case "grpc":
			w.Header().Set("Grpc-Status", "0")
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}
	}))
	defer srv.Close()
	opts := DefaultOptions()
	opts.CreationBudget = 3
	c, _ := New(opts)
	send := func(op string, named bool) error {
		ctx := context.Background()
		if named {
			ctx = WithOperation(ctx, op)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/rpc?op="+op, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		_, err := c.Do(req)
		return err
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = send("add", true) }()
	}
	wg.Wait()
	for range 5 {
		_ = send("other", true)
		_ = send("fails", true)
		_ = send("grpc", true)
		_ = send("unnamed", false)
	}
	count := func(op string) int32 {
		n, ok := served.Load(op)
		if !ok {
			return 0
		}
		return n.(*atomic.Int32).Load()
	}
	if count("add") != 3 || count("other") != 3 || count("grpc") != 3 {
		t.Errorf("served add %d, other %d, grpc %d; want 3 each", count("add"), count("other"), count("grpc"))
	}
	if count("fails") != 5 || count("unnamed") != 5 {
		t.Errorf("served fails %d, unnamed %d; want 5 each (failures and other requests aren't counted)", count("fails"), count("unnamed"))
	}
	if eps, held := c.CreationBudget(); len(eps) != 3 || held != 7+2+2 {
		t.Errorf("budget %v, held %d", eps, held)
	}
}
