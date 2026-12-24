package httpx

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestRolledBackSentAgain: a request undone by another one's transaction
// is sent again, whole; any other server error isn't.
func TestRolledBackSentAgain(t *testing.T) {
	t.Parallel()
	const stale = `{"trace": "org.springframework.orm.ObjectOptimisticLockingFailureException: Row was already updated or deleted by another transaction"}`
	for _, tc := range []struct {
		name, fault string
		fails, want int32 // the answers that fail, and the requests expected
		status      int
		together    bool
	}{
		{"once", stale, 1, 2, 200, false},
		{"always", stale, 99, 3, 500, false},
		{"deadlock", "SQLSTATE[40001]: Deadlock found when trying to get lock; try restarting transaction", 1, 2, 200, false},
		{"another error", "java.lang.NullPointerException", 1, 1, 500, false},
		{"a race on purpose", stale, 1, 1, 500, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var seen atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				if string(b) != "token=abc" || r.Header.Get("X-Probe") != "1" {
					t.Errorf("request %d: %q %v", seen.Load()+1, b, r.Header)
				}
				if seen.Add(1) <= tc.fails {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, tc.fault)
				}
			}))
			defer srv.Close()
			c, err := New(DefaultOptions())
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if tc.together {
				if ctx, _, err = c.Together(ctx, 2); err != nil {
					t.Fatal(err)
				}
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/", strings.NewReader("token=abc"))
			req.Header.Set("X-Probe", "1")
			ex, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if ex.Response.StatusCode != tc.status || seen.Load() != tc.want {
				t.Errorf("status %d after %d requests, want %d after %d", ex.Response.StatusCode, seen.Load(), tc.status, tc.want)
			}
		})
	}
}
