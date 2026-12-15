package tlsprobe

import "testing"

func TestSimulate(t *testing.T) {
	t.Parallel()
	reg, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	modernClient := ClientProfile{ID: "c", Versions: []uint16{TLS13, TLS12},
		Suites: []uint16{0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030}, Groups: []uint16{0x11EC, 0x001D, 0x0017, 0x0018}}
	oldClient := ClientProfile{ID: "o", Versions: []uint16{TLS12, TLS11, TLS10},
		Suites: []uint16{0xC030, 0xC02F, 0x0035, 0x002F, 0x000A}, Groups: []uint16{0x0017, 0x0018, 0x0019}}
	for _, tt := range []struct {
		name   string
		res    *Result
		client ClientProfile
		ok     bool
		ver    uint16
		suite  uint16
		group  uint16
	}{
		{"TLS 1.3, the client's key share", &Result{Versions: []uint16{TLS12, TLS13},
			Suites: map[uint16][]uint16{TLS13: {0x1302, 0x1301}}, Groups13: []uint16{0x001D, 0x11EC}},
			modernClient, true, TLS13, 0x1301, 0x11EC},
		{"TLS 1.3, the server's order", &Result{Versions: []uint16{TLS13},
			Suites: map[uint16][]uint16{TLS13: {0x1302, 0x1301}}, ServerOrder: map[uint16]bool{TLS13: true}, Groups13: []uint16{0x001D}},
			modernClient, true, TLS13, 0x1302, 0x001D},
		{"TLS 1.2, server order", &Result{Versions: []uint16{TLS12},
			Suites: map[uint16][]uint16{TLS12: {0xC030, 0xC02F, 0x002F}}, ServerOrder: map[uint16]bool{TLS12: true}, Groups12: []uint16{0x0018}},
			modernClient, true, TLS12, 0xC030, 0x0018},
		{"TLS 1.2, client order", &Result{Versions: []uint16{TLS12},
			Suites: map[uint16][]uint16{TLS12: {0xC030, 0xC02F, 0x002F}}, Groups12: []uint16{0x0017}},
			modernClient, true, TLS12, 0xC02F, 0x0017},
		{"ECDHE without a common curve: RSA key exchange", &Result{Versions: []uint16{TLS12},
			Suites: map[uint16][]uint16{TLS12: {0xC030, 0x0035}}, ServerOrder: map[uint16]bool{TLS12: true}, Groups12: []uint16{0x0019}},
			modernClient, false, TLS12, 0, 0},
		{"no common group in TLS 1.3", &Result{Versions: []uint16{TLS13},
			Suites: map[uint16][]uint16{TLS13: {0x1303}}, Groups13: []uint16{0x0019}},
			modernClient, false, TLS13, 0, 0},
		{"no common version", &Result{Versions: []uint16{TLS10},
			Suites: map[uint16][]uint16{TLS10: {0x000A}}}, modernClient, false, 0, 0, 0},
		{"an old client on TLS 1.0", &Result{Versions: []uint16{TLS10},
			Suites: map[uint16][]uint16{TLS10: {0x000A, 0x002F}}, ServerOrder: map[uint16]bool{TLS10: true}}, oldClient, true, TLS10, 0x000A, 0},
	} {
		n := Simulate(tt.res, reg, tt.client)
		if n.OK != tt.ok || n.Version != tt.ver || n.Suite != tt.suite || n.Group != tt.group {
			t.Errorf("%s: %+v, want ok %v version %x suite %x group %x", tt.name, n, tt.ok, tt.ver, tt.suite, tt.group)
		}
	}
}

// TestClients: the embedded profiles parse, and each offers something.
func TestClients(t *testing.T) {
	t.Parallel()
	cs, err := Clients()
	if err != nil || len(cs) < 10 {
		t.Fatalf("%d clients, %v", len(cs), err)
	}
	for _, c := range cs {
		if c.ID == "" || c.Name == "" || len(c.Versions) == 0 || len(c.Suites) == 0 {
			t.Errorf("profile %+v", c)
		}
	}
}
