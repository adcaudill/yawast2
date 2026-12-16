package tlsprobe

import (
	"slices"
	"strings"
	"testing"
)

func TestRemediate(t *testing.T) {
	t.Parallel()
	reg, _ := Default()
	clients, err := Clients()
	if err != nil {
		t.Fatal(err)
	}
	// badssl.com's shape: TLS 1.0 to 1.2, RSA key exchange, CBC, 3DES, and
	// ECDHE-RSA-AES-GCM, in the server's order; no TLS 1.3.
	legacy := &Result{
		Versions: []uint16{TLS10, TLS11, TLS12},
		Suites: map[uint16][]uint16{
			TLS10: {0xC013, 0x002F, 0x000A},
			TLS11: {0xC013, 0x002F, 0x000A},
			TLS12: {0xC02F, 0xC030, 0xC013, 0x002F, 0x009C, 0x000A},
		},
		ServerOrder: map[uint16]bool{TLS10: true, TLS11: true, TLS12: true},
		Groups12:    []uint16{23, 24},
	}
	plan := Remediate(legacy, reg, clients, false)
	var ids []string
	for _, s := range plan.Steps {
		ids = append(ids, s.ID)
	}
	if strings.Join(ids, " ") != "protocols-deprecated suites tls13" {
		t.Fatalf("steps %v", ids)
	}
	for _, s := range plan.Steps {
		if len(s.Lost) != 0 {
			t.Errorf("%s: lost %v (every captured client has TLS 1.2 and ECDHE-AES-GCM)", s.ID, s.Lost)
		}
	}
	if !slices.Equal(plan.Final.Suites[TLS12], []uint16{0xC02F, 0xC030}) || !plan.Final.Supports(TLS13) || plan.Final.Supports(TLS10) {
		t.Errorf("final %+v", plan.Final)
	}
	if len(plan.Steps[2].Improved) == 0 || !plan.Steps[2].Added {
		t.Errorf("TLS 1.3 step: %+v", plan.Steps[2])
	}
	if legacy.Supports(TLS13) || len(legacy.Suites[TLS12]) != 6 {
		t.Error("Remediate changed the result it was given")
	}

	// TLS 1.0 alone, RSA key exchange only: TLS 1.2 comes in with standard
	// suites, in one step, and no client is reported locked out between.
	old := &Result{Versions: []uint16{TLS10}, Suites: map[uint16][]uint16{TLS10: {0x002F}}, ServerOrder: map[uint16]bool{}}
	plan = Remediate(old, reg, clients, false)
	if len(plan.Steps) == 0 || plan.Steps[0].ID != "protocols-deprecated" || !plan.Steps[0].Added || len(plan.Steps[0].Lost) != 0 {
		t.Fatalf("TLS 1.0 alone: %+v", plan.Steps)
	}

	// A modern server: nothing to change.
	modern := &Result{
		Versions:    []uint16{TLS12, TLS13},
		Suites:      map[uint16][]uint16{TLS12: {0xC02F, 0xCCA8}, TLS13: {0x1301, 0x1302}},
		ServerOrder: map[uint16]bool{},
		Groups12:    []uint16{29, 23}, Groups13: []uint16{29, 23},
	}
	if plan := Remediate(modern, reg, clients, false); len(plan.Steps) != 0 {
		t.Errorf("modern: %+v", plan.Steps)
	}

	// TLS 1.2 with only ECDHE-CBC suites keeps no AEAD suite: standard ones
	// are added.
	cbc := &Result{Versions: []uint16{TLS12}, Suites: map[uint16][]uint16{TLS12: {0xC013, 0xC014}}, ServerOrder: map[uint16]bool{},
		Groups12: []uint16{23}}
	plan = Remediate(cbc, reg, clients, false)
	if len(plan.Steps) == 0 || plan.Steps[0].ID != "suites" || !plan.Steps[0].Added {
		t.Errorf("CBC alone: %+v", plan.Steps)
	}
}
