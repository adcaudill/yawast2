package oob

import (
	"context"
	"strings"
	"sync"
	"time"
)

// Session hands out payload hosts for a scan and reports what reaches each:
// it polls the server in the background, and calls a host's callback with
// every interaction it had, a poll after the first (a DNS lookup and the
// HTTP request after it arrive together): once, or again as more arrive
// until the callback has what it waits for. Finish waits for late ones.
type Session struct {
	c        *Client
	interval time.Duration

	mu       sync.Mutex
	expects  map[string]*expect // by unique ID
	issued   int
	received int
	matched  int
	pollErr  error

	stop chan struct{}
	done chan struct{}
}

type expect struct {
	hit   func([]Interaction) bool
	got   []Interaction
	first time.Time
	fired bool // done, or being told
	known bool // counted as matched
}

// Stats says what a session did.
type Stats struct {
	Server       string
	Payloads     int   // hosts handed out
	Interactions int   // interactions the server reported
	Matched      int   // payloads that had one
	PollError    error // the last poll's error, if it failed
}

// NewSession starts a session on a registered client, polling every
// interval (5 seconds when zero).
func NewSession(c *Client, interval time.Duration) *Session {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	return &Session{c: c, interval: interval, expects: map[string]*expect{}}
}

// Server is the server's host.
func (s *Session) Server() string { return s.c.Server() }

// Payload returns a new host for a payload; hit is called with the
// interactions that reach it (from the poller's goroutine): once, when it
// returns true; after false, again with all of them when more arrive (a
// mail gateway that looks the host up mustn't hide the browser that comes
// later).
func (s *Session) Payload(hit func([]Interaction) bool) string {
	id, host := s.c.NewHost()
	s.mu.Lock()
	s.expects[id] = &expect{hit: hit}
	s.issued++
	s.mu.Unlock()
	return host
}

// Start polls in the background until Finish.
func (s *Session) Start(ctx context.Context) {
	s.stop, s.done = make(chan struct{}), make(chan struct{})
	go func() {
		defer close(s.done)
		t := time.NewTicker(s.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stop:
				return
			case <-t.C:
				s.poll(ctx, false)
			}
		}
	}()
}

// poll reads the server's interactions, files them under their payloads,
// and calls the callbacks of those whose first interaction is a poll old
// (all with any, when final).
func (s *Session) poll(ctx context.Context, final bool) {
	is, err := s.c.Poll(ctx)
	now := time.Now()
	var fire []*expect
	s.mu.Lock()
	s.pollErr = err
	s.received += len(is)
	for _, i := range is {
		e := s.expects[s.idOf(i)]
		if e == nil || e.fired {
			continue
		}
		if e.first.IsZero() {
			e.first = now
		}
		e.got = append(e.got, i)
	}
	for _, e := range s.expects {
		if !e.fired && !e.first.IsZero() && (final || now.Sub(e.first) >= s.interval) {
			e.fired = true
			if !e.known {
				e.known = true
				s.matched++
			}
			fire = append(fire, e)
		}
	}
	s.mu.Unlock()
	for _, e := range fire {
		if e.hit(e.got) {
			continue
		}
		s.mu.Lock()
		e.fired, e.first = false, time.Time{}
		s.mu.Unlock()
	}
}

// idOf is the payload an interaction is for: its unique ID, or the payload
// ID its full ID starts with (a DNS name with labels before it).
func (s *Session) idOf(i Interaction) string {
	if _, ok := s.expects[i.UniqueID]; ok {
		return i.UniqueID
	}
	for _, label := range strings.Split(i.FullID, ".") {
		if _, ok := s.expects[label]; ok {
			return label
		}
	}
	return i.UniqueID
}

// Finish stops the background poller, keeps polling for grace (for
// interactions that come late, such as a job's), reports what's left,
// and deregisters.
func (s *Session) Finish(ctx context.Context, grace time.Duration) Stats {
	if s.stop != nil {
		close(s.stop)
		<-s.done
	}
	s.mu.Lock()
	issued := s.issued
	s.mu.Unlock()
	if issued > 0 {
		deadline := time.Now().Add(grace)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			s.poll(ctx, false)
			select {
			case <-ctx.Done():
			case <-time.After(min(s.interval, time.Until(deadline))):
			}
		}
		s.poll(context.WithoutCancel(ctx), true)
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = s.c.Close(cctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{Server: s.c.Server(), Payloads: s.issued, Interactions: s.received, Matched: s.matched, PollError: s.pollErr}
}
