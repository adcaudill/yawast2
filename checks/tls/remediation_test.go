package tlscheck

import (
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/internal/tlsprobe/probetest"
)

// TestRemediation: a server with TLS 1.0 and CBC suites gets a plan naming
// the rules each step fixes and the OpenSSL cipher string to keep; a
// modern one gets none.
func TestRemediation(t *testing.T) {
	srv := probetest.Start(t, probetest.Config{Suites: map[uint16][]uint16{
		tlsprobe.TLS10: {0xC013},
		tlsprobe.TLS12: {0xC02F, 0xC013},
	}, Curves: []uint16{23}, ServerOrder: true})
	rep := enginetest.Run(t, "https://"+srv.Addr+"/", engine.Safe, Config{}, Remediation{})
	obs := enginetest.Observations(rep, "tls.remediation")
	if len(obs) != 1 {
		t.Fatalf("observations: %+v", obs)
	}
	items := strings.Join(obs[0].Items, "\n")
	for _, want := range []string{"Disable TLS 1.0 and TLS 1.1 (fixes tls.protocol.deprecated)", "fixes tls.cipher.cbc", "Enable TLS 1.3"} {
		if !strings.Contains(items, want) {
			t.Errorf("missing %q in\n%s", want, items)
		}
	}
	if obs[0].Data["openssl_ciphers"] != "ECDHE-RSA-AES128-GCM-SHA256" || strings.Contains(items, "lose access:") {
		t.Errorf("data %+v", obs[0].Data)
	}

	modern := probetest.Start(t, probetest.Config{Suites: map[uint16][]uint16{
		tlsprobe.TLS12: {0xC02F}, tlsprobe.TLS13: {0x1301},
	}, Curves: []uint16{29, 23}, Groups13: []uint16{29, 23}})
	rep = enginetest.Run(t, "https://"+modern.Addr+"/", engine.Safe, Config{}, Remediation{})
	if obs := enginetest.Observations(rep, "tls.remediation"); len(obs) != 0 {
		t.Errorf("modern: %+v", obs)
	}
}
