package mail

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// txt returns a TXT record, split into 255-byte strings.
func txt(name, value string) string {
	var parts []string
	for len(value) > 255 {
		parts = append(parts, `"`+value[:255]+`"`)
		value = value[255:]
	}
	parts = append(parts, `"`+value+`"`)
	return name + " 300 IN TXT " + strings.Join(parts, " ")
}

// rsaKey returns a base64 RSA public key of the given size (not a usable
// key: only its size matters here).
func rsaKey(bits int) string {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(1))
	return base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&rsa.PublicKey{N: n, E: 65537}))
}

func scan(t *testing.T, domain string, settings engine.Settings, zone ...string) *finding.Report {
	t.Helper()
	srv := dnsxtest.Start(t, zone...)
	settings.DNS, settings.MailDomain = srv.Client(), domain
	return enginetest.RunWith(t, "https://"+domain+"/", engine.Passive, settings, MX{}, SPF{}, DMARC{}, DKIM{})
}

func rules(rep *finding.Report) []string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.RuleID)
	}
	sort.Strings(out)
	return out
}

func TestReceivingDomain(t *testing.T) {
	rep := scan(t, "recv.example", engine.Settings{},
		"recv.example. 300 IN MX 10 alias.recv.example.",
		"recv.example. 300 IN MX 20 gone.recv.example.",
		"recv.example. 300 IN MX 30 mx.unregistered.example.",
		"recv.example. 300 IN MX 40 internal.recv.example.",
		"recv.example. 300 IN MX 50 1.2.3.4.",
		"alias.recv.example. 300 IN CNAME real.recv.example.",
		"real.recv.example. 300 IN A 8.8.8.8",
		"internal.recv.example. 300 IN A 10.1.2.3",
		"recv.example. 300 IN NS ns.recv.example.",
	)
	want := []string{ruleDMARCMissing, ruleMXCNAME, ruleMXDangling, ruleMXIPLiteral, ruleMXNoAddr, ruleMXPrivate, ruleSPFMissing}
	sort.Strings(want)
	if got := rules(rep); !slices.Equal(got, want) {
		t.Errorf("rules %v, want %v", got, want)
	}
}

func TestPolicies(t *testing.T) {
	rep := scan(t, "pol.example", engine.Settings{},
		"pol.example. 300 IN MX 10 mx.pol.example.", "mx.pol.example. 300 IN A 8.8.4.4",
		txt("pol.example.", "v=spf1 mx +all"),
		txt("_dmarc.pol.example.", "v=DMARC1; p=quarantine; sp=none; pct=25"),
	)
	want := []string{ruleDMARCNoReports, ruleDMARCNotEnforcing, ruleDMARCSubWeaker, ruleSPFPassAll}
	if got := rules(rep); !slices.Equal(got, want) {
		t.Errorf("rules %v, want %v", got, want)
	}
}

func TestDomainWithoutMail(t *testing.T) {
	// Nothing published: spoofable, reported once (not as missing SPF and DMARC).
	rep := scan(t, "parked.example", engine.Settings{}, "parked.example. 300 IN A 192.0.2.5")
	if got := rules(rep); !slices.Equal(got, []string{ruleNoMailSpoofable}) {
		t.Errorf("parked: %v", got)
	}
	if d := rep.Findings[0].Evidence.Data; d["missing"] != `SPF "v=spf1 -all", DMARC p=reject` || d["recommended"] == "" {
		t.Errorf("data: %v", d)
	}
	// Locked down: nothing to report.
	rep = scan(t, "locked.example", engine.Settings{},
		"locked.example. 300 IN MX 0 .", txt("locked.example.", "v=spf1 -all"), txt("_dmarc.locked.example.", "v=DMARC1; p=reject"))
	if got := rules(rep); len(got) != 0 {
		t.Errorf("locked: %v", got)
	}
	// A domain that sends mail (its SPF authorizes servers) gets the usual checks.
	rep = scan(t, "sender.example", engine.Settings{}, txt("sender.example.", "v=spf1 ip4:192.0.2.0/24 -all"))
	if got := rules(rep); !slices.Equal(got, []string{ruleDMARCMissing}) {
		t.Errorf("sender: %v", got)
	}
}

func TestDKIM(t *testing.T) {
	rep := scan(t, "dk.example", engine.Settings{DKIMSelectors: []string{"custom"}},
		txt("google._domainkey.dk.example.", "v=DKIM1; k=rsa; p="+rsaKey(2048)),
		txt("selector1._domainkey.dk.example.", "v=DKIM1; p="+rsaKey(1024)),
		txt("custom._domainkey.dk.example.", "v=DKIM1; p="+rsaKey(512)+"; t=y; h=sha1"),
		txt("k1._domainkey.dk.example.", "v=DKIM1; p="),
		txt("s1._domainkey.dk.example.", "v=DKIM1; k=rsa; p=@@@"),
		txt("_dmarc.dk.example.", "v=DMARC1; p=reject; rua=mailto:r@dk.example"), txt("dk.example.", "v=spf1 a -all"),
		"dk.example. 300 IN A 192.0.2.1",
	)
	want := []string{ruleDKIM1024, ruleDKIMInvalid, ruleDKIMBroken, ruleDKIMSHA1, ruleDKIMTesting}
	sort.Strings(want)
	if got := rules(rep); !slices.Equal(got, want) {
		t.Errorf("rules %v, want %v", got, want)
	}
	values := map[string]string{}
	for _, o := range rep.Observations {
		if o.Kind == "mail.dkim" {
			values[o.Subject] = o.Value
		}
	}
	if values["google._domainkey.dk.example"] != "rsa 2048" || values["k1._domainkey.dk.example"] != "revoked" {
		t.Errorf("observations: %v", values)
	}

	// A wildcard TXT record answers every selector: only given ones count.
	rep = scan(t, "wild.example", engine.Settings{}, txt("*.wild.example.", "v=DKIM1; p="+rsaKey(1024)))
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.RuleID, "mail.dkim") {
			t.Errorf("wildcard: %s %v", f.RuleID, f.Evidence.Data)
		}
	}
}
