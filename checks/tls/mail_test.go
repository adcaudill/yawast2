package tlscheck

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
	"github.com/adcaudill/yawast2/internal/truststore"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// rrsig is a signature record for zones in these tests; the checks look
// for signatures, they do not validate them.
func rrsig(name, covered string) string {
	return fmt.Sprintf("%s 300 IN RRSIG %s 13 3 300 20300101000000 20200101000000 12345 example.com. "+
		"c2lnbmF0dXJlc2lnbmF0dXJlc2lnbmF0dXJlc2lnbmF0dXJl", name, covered)
}

func spkiHash(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func TestDANE(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	name := "_" + port + "._tcp.localhost."
	good := spkiHash(srv.Certificate())
	cases := []struct {
		name  string
		zone  []string
		rules string
		value string
	}{
		{"matching and signed", []string{name + " 300 IN TLSA 3 1 1 " + good, rrsig(name, "TLSA")}, "", "1 of 1 matching"},
		{"stale record", []string{name + " 300 IN TLSA 3 1 1 " + strings.Repeat("ab", 32), name + " 300 IN TLSA 2 0 1 " + strings.Repeat("cd", 32),
			rrsig(name, "TLSA")}, ruleDANEMismatch, "0 of 2 matching"},
		{"unsigned", []string{name + " 300 IN TLSA 3 1 1 " + good}, ruleDANEUnsigned, "1 of 1 matching"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dnsSrv := dnsxtest.Start(t, c.zone...)
			target := "https://localhost:" + port + "/"
			rep := enginetest.RunWith(t, target, engine.Safe, engine.Settings{DNS: dnsSrv.Client()}, Certificate{}, DANE{})
			var got []string
			for _, f := range rep.Findings {
				if strings.HasPrefix(f.RuleID, "tls.dane") {
					got = append(got, f.RuleID)
				}
			}
			if strings.Join(got, ",") != c.rules {
				t.Errorf("findings %v, want %q", got, c.rules)
			}
			if o := enginetest.Observations(rep, "tls.dane"); len(o) != 1 || o[0].Value != c.value {
				t.Errorf("observation: %+v", o)
			}
		})
	}
}

func TestTLSAMatchesTrustAnchor(t *testing.T) {
	root := tlsxtest.NewRoot(t, "DANE Root")
	inter := root.Intermediate(t, "DANE Intermediate")
	leaf, _ := inter.Issue(t, tlsxtest.Template("dane.test"), nil)
	full := sha256.Sum256(inter.Cert.Raw)
	served := []*x509.Certificate{leaf, inter.Cert}
	for _, c := range []struct {
		rr   *dns.TLSA
		want bool
	}{
		{&dns.TLSA{Usage: 2, Selector: 0, MatchingType: 1, Certificate: hex.EncodeToString(full[:])}, true},
		{&dns.TLSA{Usage: 3, Selector: 0, MatchingType: 1, Certificate: hex.EncodeToString(full[:])}, false}, // not the leaf
		{&dns.TLSA{Usage: 3, Selector: 1, MatchingType: 0, Certificate: hex.EncodeToString(leaf.RawSubjectPublicKeyInfo)}, true},
		{&dns.TLSA{Usage: 0, Selector: 1, MatchingType: 1, Certificate: spkiHash(root.Cert)}, false}, // root not served or given
	} {
		if got := TLSAMatches(c.rr, served, nil); got != c.want {
			t.Errorf("%v: got %v", c.rr, got)
		}
	}
	if !TLSAMatches(&dns.TLSA{Usage: 0, Selector: 1, MatchingType: 1, Certificate: spkiHash(root.Cert)}, served, []*x509.Certificate{root.Cert}) {
		t.Error("an anchor given (fetched issuer) matches")
	}
}

// policyServer serves an MTA-STS policy over HTTPS for mta-sts.example.com,
// with a certificate from a root that becomes the "Mozilla" store.
func policyServer(t *testing.T, policy string) {
	t.Helper()
	root := tlsxtest.NewRoot(t, "Policy Root")
	key := tlsxtest.Key(t)
	leaf, _ := root.Issue(t, tlsxtest.Template("mta-sts.example.com"), key)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/mta-sts.txt" || policy == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, policy)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	prevLoc, prevStore := policyLocation, mozillaStore
	policyLocation = func(string) (string, string) {
		u, _ := url.Parse(srv.URL)
		return u.Host, srv.URL + "/.well-known/mta-sts.txt"
	}
	store := tlsxtest.Store(t, nil, root)
	mozillaStore = func() (*truststore.Store, error) { return store, nil }
	t.Cleanup(func() { policyLocation, mozillaStore = prevLoc, prevStore })
}

const enforcePolicy = "version: STSv1\r\nmode: enforce\r\nmx: *.example.com\r\nmax_age: 604800\r\n"

func TestMailTransport(t *testing.T) {
	mx := []string{"example.com. 300 IN MX 10 mx1.example.com.", "example.com. 300 IN MX 20 mx2.example.com."}
	sts := `_mta-sts.example.com. 300 IN TXT "v=STSv1; id=20261201"`
	rpt := `_smtp._tls.example.com. 300 IN TXT "v=TLSRPTv1; rua=mailto:tls@example.com"`
	tlsa := func(host string, signed bool) []string {
		name := "_25._tcp." + host + "."
		out := []string{name + " 300 IN TLSA 3 1 1 " + strings.Repeat("ab", 32)}
		if signed {
			out = append(out, rrsig(name, "TLSA"))
		}
		return out
	}
	cases := []struct {
		name   string
		zone   []string
		policy string
		rules  string
		obs    string
	}{
		{"MTA-STS enforce with TLS-RPT", append([]string{sts, rpt}, mx...), enforcePolicy, "", "enforce"},
		{"nothing", mx, "", ruleMailNoTransport, ""},
		{"null MX", []string{"example.com. 300 IN MX 0 ."}, "", "", ""},
		{"MX not covered", append([]string{sts, rpt}, mx...),
			"version: STSv1\nmode: enforce\nmx: mx1.example.com\nmax_age: 604800\n", ruleMTASTSMXMismatch, "enforce"},
		{"testing, no TLS-RPT", append([]string{sts}, mx...),
			"version: STSv1\nmode: testing\nmx: *.example.com\nmax_age: 86400\n", ruleMTASTSTesting + "," + ruleTLSRPTMissing, "testing"},
		{"record without id", append([]string{`_mta-sts.example.com. 300 IN TXT "v=STSv1;"`}, mx...), enforcePolicy,
			ruleMTASTSInvalid + "," + ruleMailNoTransport, "invalid"},
		{"policy missing", append([]string{sts}, mx...), "", ruleMTASTSInvalid + "," + ruleMailNoTransport, "invalid"},
		{"DANE on every MX", append(append(append([]string{rpt}, mx...), tlsa("mx1.example.com", true)...), tlsa("mx2.example.com", true)...),
			"", "", ""},
		{"DANE unsigned", append(append(append([]string{}, mx...), tlsa("mx1.example.com", false)...), tlsa("mx2.example.com", true)...),
			"", ruleMailDANEUnsigned + "," + ruleMailNoTransport, ""},
		{"bad TLS-RPT", append([]string{sts, `_smtp._tls.example.com. 300 IN TXT "v=TLSRPTv1; rua=tls@example.com"`}, mx...),
			enforcePolicy, ruleTLSRPTInvalid, "enforce"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			policyServer(t, c.policy)
			dnsSrv := dnsxtest.Start(t, c.zone...)
			rep := enginetest.RunWith(t, "https://www.example.com/", engine.Passive, engine.Settings{DNS: dnsSrv.Client()}, MailTransport{})
			if got := ruleList(rep); got != c.rules {
				t.Errorf("findings %q, want %q", got, c.rules)
			}
			o := enginetest.Observations(rep, "mail.mta-sts")
			if (c.obs == "" && len(o) != 0) || (c.obs != "" && (len(o) != 1 || o[0].Value != c.obs)) {
				t.Errorf("MTA-STS observation: %+v", o)
			}
		})
	}
}

func ruleList(rep *finding.Report) string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.RuleID)
	}
	return strings.Join(out, ",")
}
