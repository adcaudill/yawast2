package scan

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// fakeMX is a minimal SMTP server: STARTTLS with a self-signed certificate,
// AUTH offered before TLS, VRFY answered, and (if relay) any recipient
// accepted. It records the commands it received.
type fakeMX struct {
	ln    net.Listener
	relay bool
	cert  tls.Certificate
	mu    sync.Mutex
	cmds  []string
}

func startMX(t *testing.T, relay bool) *fakeMX {
	ca := tlsxtest.NewRoot(t, "Fake Root")
	leaf, key := ca.Issue(t, tlsxtest.Template("mx.mail.example"), nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &fakeMX{ln: ln, relay: relay, cert: tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(c)
		}
	}()
	return m
}

func (m *fakeMX) serve(c net.Conn) {
	defer c.Close()
	var conn = c
	r := bufio.NewReader(conn)
	w := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
	w("220 mx.mail.example ESMTP Postfix")
	tlsOn := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		m.mu.Lock()
		m.cmds = append(m.cmds, cmd)
		m.mu.Unlock()
		verb := strings.ToUpper(strings.Fields(cmd + " x")[0])
		switch verb {
		case "EHLO":
			if tlsOn {
				w("250-mx.mail.example")
				w("250 AUTH PLAIN")
			} else {
				w("250-mx.mail.example")
				w("250-AUTH PLAIN LOGIN")
				w("250 STARTTLS")
			}
		case "STARTTLS":
			w("220 go ahead")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{m.cert}, MinVersion: tls.VersionTLS12})
			if tc.Handshake() != nil {
				return
			}
			conn, r, tlsOn = tc, bufio.NewReader(tc), true
		case "VRFY":
			w("250 <postmaster@mail.example>")
		case "MAIL":
			w("250 ok")
		case "RCPT":
			if m.relay {
				w("250 ok")
			} else {
				w("554 relay access denied")
			}
		case "QUIT":
			w("221 bye")
			return
		default:
			w("502 not implemented")
		}
	}
}

func (m *fakeMX) received(prefix string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.cmds {
		if strings.HasPrefix(strings.ToUpper(c), prefix) {
			return true
		}
	}
	return false
}

func TestMailScan(t *testing.T) {
	m := startMX(t, true)
	_, port, _ := net.SplitHostPort(m.ln.Addr().String())
	old := mxPort
	mxPort = port
	t.Cleanup(func() { mxPort = old })
	dns := dnsxtest.Start(t,
		"mail.example. 300 IN MX 10 localhost.",
		"mail.example. 300 IN MX 20 mx2.mail.example.", // the same address: scanned once
		"mail.example. 300 IN MX 30 aspmx.l.google.com.",
		"localhost. 300 IN A 127.0.0.1",
		"mx2.mail.example. 300 IN A 127.0.0.1",
		"aspmx.l.google.com. 300 IN A 127.0.0.2",
		`mail.example. 300 IN TXT "v=spf1 mx -all"`,
		`_dmarc.mail.example. 300 IN TXT "v=DMARC1; p=reject; rua=mailto:d@mail.example"`,
	)
	var mu sync.Mutex
	var events []finding.Event
	plan, err := Prepare(context.Background(), Request{
		Mode: Mail, Target: "mail.example", Level: "intrusive",
		Checks: []string{"mail.*", "tls.certificate"}, Enable: []string{"mail.open-relay"},
		Options: Values{"rate": 0.0, "dns-server": dns.Client().Servers},
	}, Policy{Allow: []string{"*.mail.example", "mail.example", "localhost"}})
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if len(plan.mx) != 1 || plan.mx[0].host != "localhost" {
		t.Fatalf("mx parts: %+v notes %v", plan.mx, plan.notes)
	}
	notes := strings.Join(plan.notes, " | ")
	if !strings.Contains(notes, "same addresses as localhost") || !strings.Contains(notes, "aspmx.l.google.com was not scanned") {
		t.Errorf("notes: %s", notes)
	}

	rep, err := plan.Run(context.Background(), observerFunc(func(e finding.Event) { mu.Lock(); events = append(events, e); mu.Unlock() }))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		got[f.RuleID] = f
	}
	for _, rule := range []string{"mail.smtp.auth-plaintext", "mail.smtp.vrfy", "mail.smtp.open-relay", "tls.cert.untrusted"} {
		if _, ok := got[rule]; !ok {
			t.Errorf("missing %s; got %v", rule, keys(got))
		}
	}
	// No MTA-STS: certificate validation does not matter to senders.
	if f := got["tls.cert.untrusted"]; f.Severity != finding.SeverityInfo || !strings.Contains(f.Evidence.Data["severity_context"], "do not validate") {
		t.Errorf("untrusted certificate: %s %v", f.Severity, f.Evidence.Data)
	}
	if m.received("DATA") {
		t.Error("the relay test sent DATA")
	}
	targets := map[string]bool{}
	for _, c := range rep.Checks {
		targets[c.Target] = true
	}
	if !targets[""] || !targets["localhost:"+port] {
		t.Errorf("check targets: %v", targets)
	}
	starts, dones := 0, 0
	for _, e := range events {
		switch e.Type {
		case finding.EventScanStart:
			starts++
		case finding.EventScanDone:
			dones++
		}
	}
	if starts != 1 || dones != 1 {
		t.Errorf("events: %d starts, %d dones", starts, dones)
	}
	if rep.Stats.BySev["info"] == 0 || plan.CheckCount() < 3 {
		t.Errorf("stats %v, checks %d", rep.Stats, plan.CheckCount())
	}
}

func TestCertSeverity(t *testing.T) {
	t.Parallel()
	enforce := &finding.Report{Observations: []finding.Observation{{Kind: "mail.mta-sts", Value: "enforce"}}}
	f := finding.Finding{RuleID: "tls.cert.hostname-mismatch", Severity: finding.SeverityHigh}
	certSeverity(enforce)(&f)
	if f.Severity != finding.SeverityHigh || !strings.Contains(f.Evidence.Data["severity_context"], "enforce") {
		t.Errorf("enforce: %+v", f)
	}
	f = finding.Finding{RuleID: "tls.protocol.deprecated", Severity: finding.SeverityMedium}
	certSeverity(&finding.Report{})(&f)
	if f.Severity != finding.SeverityMedium || f.Evidence.Data != nil {
		t.Errorf("protocol findings keep their severity: %+v", f)
	}
}

type observerFunc func(finding.Event)

func (o observerFunc) OnEvent(e finding.Event) { o(e) }

func keys(m map[string]finding.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
