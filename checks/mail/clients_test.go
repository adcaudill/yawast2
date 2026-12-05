package mail

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// serve runs handler for each connection on a new local listener, and
// returns its port.
func serve(t *testing.T, handler func(net.Conn)) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handler(c) }()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func selfSigned(t *testing.T) tls.Certificate {
	ca := tlsxtest.NewRoot(t, "Untrusted Root")
	leaf, key := ca.Issue(t, tlsxtest.Template("localhost"), nil)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
}

func TestClients(t *testing.T) {
	cert := selfSigned(t)
	// IMAP: STARTTLS, but login allowed before it.
	imapPort := serve(t, func(c net.Conn) {
		w := func(s string) { _, _ = fmt.Fprintf(c, "%s\r\n", s) }
		r := bufio.NewReader(c)
		w("* OK ready")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "a1 CAPABILITY"):
				w("* CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN")
				w("a1 OK done")
			case strings.HasPrefix(line, "a2 STARTTLS"):
				w("a2 OK begin")
				_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
				return
			}
		}
	})
	// POP3 without STLS.
	popPort := serve(t, func(c net.Conn) {
		w := func(s string) { _, _ = fmt.Fprintf(c, "%s\r\n", s) }
		r := bufio.NewReader(c)
		w("+OK ready")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "CAPA") {
				w("+OK")
				w("USER")
				w(".")
			}
		}
	})
	// Submission with implicit TLS and an untrusted certificate.
	subPort := serve(t, func(c net.Conn) {
		_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
	})
	dns := dnsxtest.Start(t,
		"_imap._tcp.cl.example. 300 IN SRV 0 0 "+imapPort+" localhost.",
		"_pop3._tcp.cl.example. 300 IN SRV 0 0 "+popPort+" localhost.",
		"_submissions._tcp.cl.example. 300 IN SRV 0 0 "+subPort+" localhost.",
		"_imaps._tcp.cl.example. 300 IN SRV 0 0 0 .", // not offered
	)
	rep := enginetest.RunWith(t, "https://cl.example/", engine.Safe, engine.Settings{DNS: dns.Client(), MailDomain: "cl.example"}, Clients{})
	got := map[string][]string{}
	for _, f := range rep.Findings {
		got[f.RuleID] = append(got[f.RuleID], f.Location.URL)
	}
	want := map[string]string{
		ruleClientPlainAuth: "pop3://localhost:" + popPort, // and imap
		ruleClientNoTLS:     "pop3://localhost:" + popPort,
		ruleClientCert:      "smtp://localhost:" + subPort, // and imap, after STARTTLS
	}
	for rule, url := range want {
		if !strings.Contains(strings.Join(got[rule], " "), url) {
			t.Errorf("%s: %v", rule, got[rule])
		}
	}
	if len(got[ruleClientPlainAuth]) != 2 || len(got[ruleClientCert]) != 2 {
		t.Errorf("findings: %v", got)
	}
	var obs []string
	for _, o := range rep.Observations {
		obs = append(obs, o.Subject+"="+o.Data["tls"])
	}
	if len(obs) != 3 {
		t.Errorf("observations: %v", obs)
	}

	// Endpoints outside the allowed targets are skipped.
	rep = enginetest.RunWith(t, "https://cl.example/", engine.Safe, engine.Settings{DNS: dns.Client(), MailDomain: "cl.example",
		AllowHost: func(string) bool { return false }}, Clients{})
	if len(rep.Findings) != 0 || !strings.Contains(strings.Join(rep.Checks[0].Notes, " "), "not an allowed target") {
		t.Errorf("allowlist: %v %v", rep.Findings, rep.Checks[0].Notes)
	}
}

func TestParseAutoconfig(t *testing.T) {
	body := []byte(`<?xml version="1.0"?><clientConfig version="1.1"><emailProvider id="x.example">
		<incomingServer type="imap"><hostname>imap.%EMAILDOMAIN%</hostname><port>993</port><socketType>SSL</socketType></incomingServer>
		<incomingServer type="pop3"><hostname>pop.x.example</hostname><port>110</port><socketType>plain</socketType></incomingServer>
		<outgoingServer type="smtp"><hostname>smtp.x.example</hostname><port>587</port><socketType>STARTTLS</socketType></outgoingServer>
		</emailProvider></clientConfig>`)
	eps, plain := parseAutoconfig(body, "x.example")
	if len(eps) != 3 || eps[0].host != "imap.x.example" || !eps[0].implicit || eps[2].implicit || len(plain) != 1 || plain[0].proto != "pop3" {
		t.Errorf("eps %+v plain %+v", eps, plain)
	}
}

func TestBIMI(t *testing.T) {
	rep := scanChecks(t, "b.example", []engine.Check{BIMI{}},
		txt("default._bimi.b.example.", "v=BIMI1; l=https://b.example/logo.svg; a=https://b.example/vmc.pem"),
		txt("_dmarc.b.example.", "v=DMARC1; p=none"))
	if r := rules(rep); len(r) != 1 || r[0] != ruleBIMIDMARC {
		t.Errorf("rules %v", r)
	}
	rep = scanChecks(t, "c.example", []engine.Check{BIMI{}}, txt("default._bimi.c.example.", "v=BIMI1; l=http://c.example/logo.svg"))
	if r := rules(rep); len(r) != 1 || r[0] != ruleBIMIInvalid {
		t.Errorf("rules %v", r)
	}
}

func scanChecks(t *testing.T, domain string, checks []engine.Check, zone ...string) *finding.Report {
	t.Helper()
	srv := dnsxtest.Start(t, zone...)
	return enginetest.RunWith(t, "https://"+domain+"/", engine.Passive, engine.Settings{DNS: srv.Client(), MailDomain: domain}, checks...)
}
