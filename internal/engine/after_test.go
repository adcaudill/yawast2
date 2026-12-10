package engine_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

type orderCheck struct {
	id, after string
	done      *atomic.Bool
	sawDone   *atomic.Bool
}

func (c orderCheck) Meta() engine.Meta {
	m := engine.Meta{ID: c.id, Name: c.id, Description: "test fixture", Phase: engine.PhaseAnalysis}
	if c.after != "" {
		m.After = []string{c.after}
	}
	return m
}

func (c orderCheck) Run(context.Context, *engine.Env) error {
	if c.after == "" {
		time.Sleep(200 * time.Millisecond)
		c.done.Store(true)
		return nil
	}
	c.sawDone.Store(c.done.Load())
	return nil
}

// TestAfter: a check waits for the check of its phase it names.
func TestAfter(t *testing.T) {
	var done, saw atomic.Bool
	enginetest.Run(t, "http://127.0.0.1:1/", engine.Passive,
		orderCheck{id: "test.reader", after: "test.writer", done: &done, sawDone: &saw},
		orderCheck{id: "test.writer", done: &done, sawDone: &saw})
	if !saw.Load() {
		t.Error("the reader ran before the writer finished")
	}
}

type leadCheck struct{ orderCheck }

func (c leadCheck) Meta() engine.Meta {
	m := c.orderCheck.Meta()
	m.Leads = true
	return m
}

// TestLeads: the phase's other checks wait for a leading check.
func TestLeads(t *testing.T) {
	var done, saw atomic.Bool
	enginetest.Run(t, "http://127.0.0.1:1/", engine.Passive,
		orderCheck{id: "test.reader", after: "test.nothing", done: &done, sawDone: &saw},
		leadCheck{orderCheck{id: "test.writer", done: &done, sawDone: &saw}})
	if !saw.Load() {
		t.Error("the reader ran before the leading check finished")
	}
}
