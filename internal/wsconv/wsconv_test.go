package wsconv

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/httpx/httpxtest"
)

// An echo socket: what the client says, it says back.
func TestConverseFrames(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := httpxtest.WSUpgrade(w, r, "")
		if c == nil {
			return
		}
		defer c.Close()
		for {
			m, err := c.Read()
			if err != nil {
				return
			}
			_ = c.Send("echo " + m)
		}
	}))
	defer srv.Close()
	client, err := httpx.New(httpx.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("ws" + strings.TrimPrefix(srv.URL, "http") + "/")
	talk := Converse(context.Background(), client, u, Options{Frames: []string{`{"type":"auth","token":"abc"}`, "second"},
		Quiet: 200 * time.Millisecond, Listen: time.Second})
	if !talk.Open() || talk.Refused() {
		t.Fatalf("status %d", talk.Status)
	}
	if got := talk.Text(); got != "echo {\"type\":\"auth\",\"token\":\"abc\"}\necho second" {
		t.Errorf("text %q", got)
	}
	// Numbers and IDs aside, two conversations alike are alike.
	if Normalize(`{"id":"3f2b1c9a-1111-2222-3333-444455556666","n":17}`) != Normalize(`{"id":"0a0b0c0d-aaaa-bbbb-cccc-ddddeeeeffff","n":4}`) {
		t.Error("Normalize keeps what changes")
	}
}
