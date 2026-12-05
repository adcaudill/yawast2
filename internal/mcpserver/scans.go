package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/scan"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Scan statuses.
const (
	statusRunning   = "running"
	statusDone      = "done"
	statusFailed    = "failed"
	statusCancelled = "cancelled"
)

// maxKept is how many finished scans are kept for their results.
const maxKept = 50

// run is one scan.
type run struct {
	id      string
	mode    scan.Mode
	target  string
	level   string
	started time.Time
	cancel  context.CancelFunc
	done    chan struct{}

	mu        sync.Mutex
	total     int
	finished  int
	findings  int
	status    string
	ended     time.Time
	report    *finding.Report
	err       error
	cancelled bool
}

// OnEvent counts progress (engine.Observer).
func (r *run) OnEvent(e finding.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch e.Type {
	case finding.EventCheckDone:
		if r.finished < r.total {
			r.finished++
		}
	case finding.EventFinding:
		r.findings++
	}
}

func (r *run) snapshot() (status string, done, total, findings int, rep *finding.Report, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status, r.finished, r.total, r.findings, r.report, r.err
}

// wait waits up to d for the scan to finish, calling tick every second.
func (r *run) wait(ctx context.Context, d time.Duration, tick func()) {
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			if tick != nil {
				tick()
			}
		}
	}
}

// manager runs scans in the background, so a scan outlives the tool call
// that started it.
type manager struct {
	base     context.Context
	defaults scan.Values
	policy   scan.Policy
	maxRun   int

	mu   sync.Mutex
	runs map[string]*run
}

var errBusy = errors.New("too many scans are running")

// start prepares and starts a scan.
func (m *manager) start(req scan.Request) (*run, error) {
	m.mu.Lock()
	running := 0
	for _, r := range m.runs {
		if s, _, _, _, _, _ := r.snapshot(); s == statusRunning {
			running++
		}
	}
	m.mu.Unlock()
	if running >= m.maxRun {
		return nil, fmt.Errorf("%w (%d, this server's limit): wait for one to finish, or cancel one", errBusy, running)
	}

	req.Options = m.defaults.Merge(req.Options)
	ctx, cancel := context.WithCancel(m.base)
	plan, err := scan.Prepare(ctx, req, m.policy)
	if err != nil {
		cancel()
		return nil, err
	}
	level := req.Level
	if level == "" {
		level = "safe"
	}
	r := &run{
		id: newID(), mode: req.Mode, target: plan.Config.Target.String(), level: level,
		started: time.Now(), cancel: cancel, done: make(chan struct{}),
		status: statusRunning, total: len(plan.Config.Checks),
	}
	m.mu.Lock()
	m.runs[r.id] = r
	m.evict()
	m.mu.Unlock()

	go func() {
		defer close(r.done)
		defer cancel()
		defer plan.Close()
		rep, err := plan.Run(ctx, r)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.report, r.err, r.ended = rep, err, time.Now()
		switch {
		case r.cancelled:
			r.status = statusCancelled
		case err != nil:
			r.status = statusFailed
		default:
			r.status = statusDone
			r.finished = r.total
		}
	}()
	return r, nil
}

func (m *manager) get(id string) (*run, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.runs[id]; ok {
		return r, nil
	}
	return nil, fmt.Errorf("no scan %q (finished scans are kept until %d newer ones finish)", id, maxKept)
}

func (m *manager) list() []*run {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*run, 0, len(m.runs))
	for _, r := range m.runs {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].started.After(out[j].started) })
	return out
}

// evict drops the oldest finished scans beyond maxKept (m.mu held).
func (m *manager) evict() {
	var finished []*run
	for _, r := range m.runs {
		if s, _, _, _, _, _ := r.snapshot(); s != statusRunning {
			finished = append(finished, r)
		}
	}
	if len(finished) <= maxKept {
		return
	}
	sort.Slice(finished, func(i, j int) bool { return finished[i].started.Before(finished[j].started) })
	for _, r := range finished[:len(finished)-maxKept] {
		delete(m.runs, r.id)
	}
}

// cancelAll stops every running scan (on shutdown).
func (m *manager) cancelAll() {
	for _, r := range m.list() {
		r.mu.Lock()
		r.cancelled = true
		r.mu.Unlock()
		r.cancel()
	}
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "scan-" + hex.EncodeToString(b)
}
