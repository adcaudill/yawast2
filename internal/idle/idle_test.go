package idle

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

type log struct {
	mu sync.Mutex
	ev []string
}

func (l *log) add(s string)  { l.mu.Lock(); l.ev = append(l.ev, s); l.mu.Unlock() }
func (l *log) Idle(r string) { l.add("idle " + r) }
func (l *log) Busy()         { l.add("busy") }

func TestWait(t *testing.T) {
	t.Parallel()
	var l log
	ctx := Track(context.Background(), &l)
	done := Wait(ctx, "mail")
	done()
	done()
	if err := Sleep(ctx, time.Millisecond, "code"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"idle mail", "busy", "idle code", "busy"}; !slices.Equal(l.ev, want) {
		t.Errorf("%q, want %q", l.ev, want)
	}
	Wait(context.Background(), "nobody asks")()
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if Sleep(stopped, time.Hour, "x") == nil {
		t.Error("Sleep outlasted its context")
	}
}

// A check with several parts is idle only while all of them wait.
func TestTogether(t *testing.T) {
	t.Parallel()
	var l log
	ctx := Track(context.Background(), &l)
	aWaits, bGo := make(chan bool), make(chan bool)
	Together(ctx, func() {
		done := Wait(ctx, "a")
		close(aWaits)
		<-bGo
		done()
	}, func() {
		<-aWaits
		l.add("b works")
		done := Wait(ctx, "b")
		done()
		close(bGo)
	})
	l.add("after")
	defer Wait(ctx, "last")()
	want := []string{"b works", "idle b", "busy"}
	if len(l.ev) < 5 || !slices.Equal(l.ev[:3], want) || !slices.Equal(l.ev[len(l.ev)-2:], []string{"after", "idle last"}) {
		t.Errorf("%q, want %q first, and to go idle after", l.ev, want)
	}
}
