package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSameRecord: uploads naming one record (a file re-sent under its name)
// count against the endpoint's budget once; different records count each.
func TestSameRecord(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("stored"))
	}))
	defer srv.Close()
	opts := DefaultOptions()
	opts.CreationBudget = 3
	c, _ := New(opts)
	upload := func(name string) error {
		ctx := context.Background()
		if name != "" {
			ctx = SameRecord(ctx, name)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/upload", strings.NewReader("--b--\r\n"))
		req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
		_, err := c.Do(req)
		return err
	}
	for range 10 {
		if err := upload("a.png"); err != nil {
			t.Fatalf("the same record again was held: %v", err)
		}
	}
	if err := upload("b.png"); err != nil {
		t.Fatalf("a second record was held: %v", err)
	}
	if err := upload("c.png"); err != nil {
		t.Fatalf("a third record was held: %v", err)
	}
	if err := upload("d.png"); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("a fourth record, past the budget of 3: %v", err)
	}
	if err := upload(""); !errors.Is(err, ErrCreationBudget) {
		t.Errorf("an unnamed upload after the budget is spent: %v", err)
	}
}
