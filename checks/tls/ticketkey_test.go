package tlscheck

import (
	"crypto/tls"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestTicketKeyGoServer: Go's tickets carry no key name (since Go 1.21 a
// server tries each of its keys), so the key can't be followed: the
// observation says so, and nothing is reported against any baseline.
func TestTicketKeyGoServer(t *testing.T) {
	target := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	rep := enginetest.Run(t, target, engine.Safe, Config{}, TicketKey{})
	obs := enginetest.Observations(rep, "tls.ticket-key")
	if len(obs) != 1 || obs[0].Value != "varies" {
		t.Fatalf("observations %+v", obs)
	}
	if f := enginetest.Find(rep, ruleTicketKeyNotRotated); len(f) != 0 {
		t.Errorf("findings %+v", f)
	}
}

// TestTicketKeyNoTickets: a server without session tickets shows nothing.
func TestTicketKeyNoTickets(t *testing.T) {
	target := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true})
	rep := enginetest.Run(t, target, engine.Safe, Config{}, TicketKey{})
	if obs := enginetest.Observations(rep, "tls.ticket-key"); len(obs) != 0 {
		t.Errorf("observations %+v", obs)
	}
}
