package mailx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
)

func kinds(s *SPF) []string {
	var out []string
	for _, p := range s.Problems {
		out = append(out, p.Kind)
	}
	return out
}

func TestSPF(t *testing.T) {
	var many []string
	for i := range 11 {
		many = append(many, fmt.Sprintf(`n%d.example. 300 IN TXT "v=spf1 ip4:192.0.2.%d -all"`, i, i))
	}
	includes := ""
	for i := range 11 {
		includes += fmt.Sprintf(" include:n%d.example", i)
	}
	srv := dnsxtest.Start(t, append(many,
		`good.example. 300 IN TXT "v=spf1 include:inc.example mx -all"`,
		`inc.example. 300 IN TXT "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"`,
		`good.example. 300 IN MX 10 mx.good.example.`,
		`many.example. 300 IN TXT "v=spf1`+includes+` -all"`,
		`passall.example. 300 IN TXT "v=spf1 +all"`,
		`viainc.example. 300 IN TXT "v=spf1 include:passall.example -all"`,
		`neutral.example. 300 IN TXT "v=spf1 ip4:192.0.2.1"`,
		`soft.example. 300 IN TXT "v=spf1 ip4:192.0.2.1 ~all"`,
		`two.example. 300 IN TXT "v=spf1 -all"`, `two.example. 300 IN TXT "v=spf1 ~all"`,
		`bad.example. 300 IN TXT "v=spf1 ip4:999.1.1.1 frob:x -all"`,
		`noinc.example. 300 IN TXT "v=spf1 include:missing.example -all"`,
		`voids.example. 300 IN TXT "v=spf1 a:v1.example a:v2.example a:v3.example -all"`,
		`loop.example. 300 IN TXT "v=spf1 include:loop2.example -all"`, `loop2.example. 300 IN TXT "v=spf1 include:loop.example -all"`,
		`redir.example. 300 IN TXT "v=spf1 redirect=inc.example"`,
		`ptr.example. 300 IN TXT "v=spf1 ptr -all"`,
		`none.example. 300 IN TXT "google-site-verification=x"`,
		`macro.example. 300 IN TXT "v=spf1 exists:%{i}.spf.example -all"`,
	)...)
	c := srv.Client()
	for _, tc := range []struct {
		domain  string
		want    []string
		all     string
		perm    bool
		lookups int
	}{
		{"good.example", nil, "-", false, 2},
		{"many.example", []string{SPFTooMany}, "-", true, 11},
		{"passall.example", []string{SPFPassAll}, "+", false, 0},
		{"viainc.example", []string{SPFPassAll}, "-", false, 1},
		{"neutral.example", []string{SPFNeutralAll}, "", false, 0},
		{"soft.example", []string{SPFSoftFail}, "~", false, 0},
		{"two.example", []string{SPFMultiple}, "", true, 0},
		{"bad.example", []string{SPFSyntax, SPFSyntax}, "-", true, 0},
		{"noinc.example", []string{SPFIncludeNone}, "-", true, 1},
		{"voids.example", []string{SPFVoids}, "-", true, 3},
		{"loop.example", []string{SPFLoop}, "-", true, 2},
		{"redir.example", nil, "-", false, 1},
		{"ptr.example", []string{SPFPtr}, "-", false, 1},
		{"macro.example", nil, "-", false, 1},
	} {
		s, err := EvaluateSPF(context.Background(), c, tc.domain)
		if err != nil {
			t.Fatal(err)
		}
		got := kinds(s)
		if tc.domain == "two.example" {
			got = got[:1] // which record is evaluated is unspecified
			s.All = ""
		}
		if !slices.Equal(got, tc.want) || s.All != tc.all || s.PermError() != tc.perm || s.Lookups != tc.lookups {
			t.Errorf("%s: problems %v all %q perm %v lookups %d", tc.domain, s.Problems, s.All, s.PermError(), s.Lookups)
		}
	}
	if s, _ := EvaluateSPF(context.Background(), c, "none.example"); s.Found {
		t.Error("a non-SPF TXT record is not SPF")
	}
}

func TestDMARC(t *testing.T) {
	srv := dnsxtest.Start(t,
		`_dmarc.ok.example. 300 IN TXT "v=DMARC1; p=reject; rua=mailto:r@ok.example,mailto:x@vendor.example!10m"`,
		`ok.example._report._dmarc.vendor.example. 300 IN TXT "v=DMARC1"`,
		`_dmarc.bad.example. 300 IN TXT "v=DMARC1; p=maybe"`,
		`_dmarc.first.example. 300 IN TXT "p=reject; v=DMARC1"`,
		`_dmarc.org.example. 300 IN TXT "v=DMARC1; p=reject; sp=none; pct=50; rua=mailto:r@other.example"`,
	)
	c := srv.Client()
	d, err := LookupDMARC(context.Background(), c, "ok.example")
	if err != nil || !d.Enforcing() || len(d.RUA) != 2 || d.RUA[1] != "mailto:x@vendor.example" {
		t.Fatalf("ok: %+v %v", d, err)
	}
	if bad := UnauthorizedReports(context.Background(), c, d); len(bad) != 0 {
		t.Errorf("authorized vendor reported: %v", bad)
	}
	if d, _ := LookupDMARC(context.Background(), c, "bad.example"); !strings.Contains(d.Invalid, "invalid policy") {
		t.Errorf("bad: %+v", d)
	}
	if d, _ := LookupDMARC(context.Background(), c, "first.example"); !strings.Contains(d.Invalid, "v=DMARC1") {
		t.Errorf("first: %+v", d)
	}
	// A subdomain without a record takes its organizational domain's sp.
	d, _ = LookupDMARC(context.Background(), c, "mail.org.example")
	if d.Source != "org.example" || d.Policy != "none" || d.Pct != 50 || d.Enforcing() {
		t.Errorf("subdomain: %+v", d)
	}
	if bad := UnauthorizedReports(context.Background(), c, d); len(bad) != 1 {
		t.Errorf("unauthorized: %v", bad)
	}
}

func TestParseDKIM(t *testing.T) {
	rsaKey := func(bits int) string {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return base64.StdEncoding.EncodeToString(der)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for rec, want := range map[string]DKIMKey{
		"v=DKIM1; k=rsa; p=" + rsaKey(2048):                               {Type: "rsa", Bits: 2048},
		"p=" + rsaKey(1024) + "; t=y; h=sha1":                             {Type: "rsa", Bits: 1024, Testing: true, Hashes: []string{"sha1"}},
		"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub): {Type: "ed25519", Bits: 256},
		"v=DKIM1; p=":    {Type: "rsa", Revoked: true},
		"v=DKIM1; p=!!!": {Type: "rsa", Invalid: "the key is not valid base64"},
		"v=DKIM2; p=abc": {Type: "rsa", Invalid: "v=DKIM2 (must be DKIM1)"},
	} {
		got := ParseDKIM(rec)
		if got.Type != want.Type || got.Bits != want.Bits || got.Revoked != want.Revoked || got.Testing != want.Testing ||
			got.Invalid != want.Invalid || !slices.Equal(got.Hashes, want.Hashes) {
			t.Errorf("%.40s: %+v, want %+v", rec, got, want)
		}
	}
	if !ParseDKIM("p=x; h=sha1").SHA1Only() || ParseDKIM("p=x; h=sha1:sha256").SHA1Only() {
		t.Error("SHA1Only")
	}
}

func TestProvider(t *testing.T) {
	for mx, want := range map[string]string{
		"aspmx.l.google.com.": "Google Workspace", "example-com.mail.protection.outlook.com": "Microsoft 365",
		"mx1.example.com": "", "mxa-001.pphosted.com": "Proofpoint", "notgoogle.com": "",
	} {
		if got := Provider(mx); got != want {
			t.Errorf("%s: %q", mx, got)
		}
	}
}
