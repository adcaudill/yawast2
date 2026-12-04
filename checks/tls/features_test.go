package tlscheck

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/internal/tlsprobe/probetest"
)

func TestFeaturesModern(t *testing.T) {
	target := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}})
	rep := enginetest.Run(t, target, engine.Safe, Features{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings on a modern configuration:\n%s", rules(rep))
	}
	if a := enginetest.Observations(rep, "tls.alpn"); len(a) != 1 || a[0].Value != "h2, http/1.1" {
		t.Errorf("ALPN: %+v", a)
	}
	f := enginetest.Observations(rep, "tls.features")
	if len(f) != 1 || f[0].Value != "ticket resumption, TLS 1.3 resumption" || f[0].Data["extended_master_secret"] != "true" ||
		f[0].Data["client_renegotiation"] != "false" || f[0].Data["fallback_scsv"] != "true" {
		t.Errorf("features: %+v", f)
	}
}

func TestFeaturesLegacy(t *testing.T) {
	srv := probetest.Start(t, probetest.Config{
		Suites:      map[uint16][]uint16{tlsprobe.TLS11: {0x002F}, tlsprobe.TLS12: {0x002F}},
		Compression: true, Heartbeat: true, NoSecureRenegotiation: true, IgnoreSCSV: true, NPN: []string{"http/1.1"},
	})
	rep := enginetest.Run(t, "https://"+srv.Addr+"/", engine.Safe, Features{})
	got := rules(rep)
	for _, want := range []string{ruleCompression, ruleInsecureReneg, ruleNoEMS, ruleNoFallbackSCSV, ruleHeartbeat, ruleNPN} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
	if strings.Contains(got, ruleClientReneg) || strings.Contains(got, ruleEarlyData) {
		t.Errorf("unexpected findings:\n%s", got)
	}
	// The fake server cannot complete a handshake: the report says what was not checked.
	var notes []string
	for _, c := range rep.Checks {
		notes = append(notes, c.Notes...)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "renegotiation and resumption") {
		t.Errorf("notes: %v", notes)
	}
}
