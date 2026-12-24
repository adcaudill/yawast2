package oob_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// TestSession: a session registers, hands out unique hosts, reports each
// host's interactions once (a DNS lookup and an HTTP request together), not
// another's, and deregisters.
func TestSession(t *testing.T) {
	srv := oobtest.New()
	defer srv.Close()
	ctx := context.Background()
	c, err := oob.Register(ctx, srv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := oob.NewSession(c, 50*time.Millisecond)
	s.Start(ctx)
	var mu sync.Mutex
	got := map[string][]oob.Interaction{}
	hosts := make([]string, 3)
	for i := range hosts {
		hosts[i] = s.Payload(func(is []oob.Interaction) bool {
			mu.Lock()
			defer mu.Unlock()
			got[hosts[i]] = append(got[hosts[i]], is...)
			return true
		})
	}
	if hosts[0] == hosts[1] || !strings.HasSuffix(hosts[0], "."+c.Domain()) || len(strings.SplitN(hosts[0], ".", 2)[0]) != 33 {
		t.Fatalf("hosts: %v", hosts)
	}
	srv.Hit(hosts[0], "dns", "192.0.2.10", "")
	srv.Hit("www."+hosts[0], "http", "192.0.2.10", "GET / HTTP/1.1\r\nHost: "+hosts[0])
	srv.Hit(hosts[2], "dns", "192.0.2.11", "")
	st := s.Finish(ctx, 300*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got[hosts[0]]) != 2 || len(got[hosts[1]]) != 0 || len(got[hosts[2]]) != 1 {
		t.Errorf("interactions: %d %d %d", len(got[hosts[0]]), len(got[hosts[1]]), len(got[hosts[2]]))
	}
	if got[hosts[0]][0].RemoteAddress != "192.0.2.10" {
		t.Errorf("first: %+v", got[hosts[0]][0])
	}
	if st.Payloads != 3 || st.Matched != 2 || st.Interactions != 3 || st.PollError != nil {
		t.Errorf("stats: %+v", st)
	}
	if len(srv.Removed) != 1 {
		t.Errorf("not deregistered: %v", srv.Removed)
	}
}

// TestRegisterToken: a server that wants a token refuses a registration
// without it, with a message naming --oob-token.
func TestRegisterToken(t *testing.T) {
	srv := oobtest.New()
	srv.Token = "lab-token"
	defer srv.Close()
	if _, err := oob.Register(context.Background(), srv.URL, "", nil); err == nil || !strings.Contains(err.Error(), "--oob-token") {
		t.Errorf("without a token: %v", err)
	}
	if _, err := oob.Register(context.Background(), srv.URL, "lab-token", nil); err != nil {
		t.Errorf("with it: %v", err)
	}
}

func TestServerURL(t *testing.T) {
	for _, bad := range []string{"", "ftp://x.example", "://"} {
		if _, err := oob.Register(context.Background(), bad, "", nil); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestPayloadKeepsWaiting: a callback that hasn't what it waits for is
// called again when more arrives, with all of it, until it has.
func TestPayloadKeepsWaiting(t *testing.T) {
	srv := oobtest.New()
	defer srv.Close()
	ctx := context.Background()
	c, err := oob.Register(ctx, srv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := oob.NewSession(c, 20*time.Millisecond)
	s.Start(ctx)
	calls := make(chan int, 10)
	host := s.Payload(func(is []oob.Interaction) bool {
		calls <- len(is)
		return is[len(is)-1].Protocol == "http"
	})
	for i, proto := range []string{"dns", "http"} {
		srv.Hit(host, proto, "192.0.2.10", "")
		select {
		case n := <-calls:
			if n != i+1 {
				t.Errorf("after the %s: %d interactions, want %d", proto, n, i+1)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("not called after the %s", proto)
		}
	}
	srv.Hit(host, "http", "192.0.2.10", "")
	if st := s.Finish(ctx, 200*time.Millisecond); st.Matched != 1 || len(calls) != 0 {
		t.Errorf("matched %d, %d more calls", st.Matched, len(calls))
	}
}
