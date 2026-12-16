package cli

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/scan"
	"github.com/adcaudill/yawast2/pkg/finding"

	_ "github.com/adcaudill/yawast2/checks/all"
)

func TestParseTLSTarget(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ raw, proto, want, err string }{
		{"mail.example.com:993", "", "tls://mail.example.com:993", ""},
		{"mx.example.com", "smtp", "smtp://mx.example.com:25", ""},
		{"mx.example.com:587", "smtp", "smtp://mx.example.com:587", ""},
		{"[2001:db8::1]:636", "", "tls://[2001:db8::1]:636", ""},
		{"db.example.com", "postgres", "postgres://db.example.com:5432", ""},
		{"mail.example.com", "", "", "port is required"},
		{"https://example.com", "", "", "not a URL"},
		{"x.example.com", "gopher", "", "unknown --starttls"},
	} {
		u, err := scan.ParseTarget(scan.TLS, c.raw, c.proto)
		switch {
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: error %v, want %q", c.raw, err, c.err)
		case c.err == "" && (err != nil || u.String() != c.want):
			t.Errorf("%s: %v, %v", c.raw, u, err)
		}
	}
}

func TestTLSChecks(t *testing.T) {
	t.Parallel()
	var ids []string
	for _, c := range slices.DeleteFunc(engine.Registered(), func(c engine.Check) bool { return !scan.TLSCheck(c.Meta()) }) {
		ids = append(ids, c.Meta().ID)
	}
	for _, want := range []string{"tls.certificate", "tls.config", "tls.robot", "tls.dane", "mail.transport"} {
		if !slices.Contains(ids, want) {
			t.Errorf("%s missing from %v", want, ids)
		}
	}
	for _, unwanted := range []string{"tls.opossum", "http.headers", "dns.records"} {
		if slices.Contains(ids, unwanted) {
			t.Errorf("%s should not run", unwanted)
		}
	}
}

// smtpServer runs an SMTP server that offers STARTTLS, then a TLS
// handshake with httptest's certificate.
func smtpServer(t *testing.T) string {
	t.Helper()
	cert := httptest.NewTLSServer(nil)
	cfg := cert.TLS.Clone()
	cert.Close()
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
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				_, _ = io.WriteString(c, "220 mx.test ESMTP\r\n")
				if l, _ := r.ReadString('\n'); !strings.HasPrefix(l, "EHLO") {
					return
				}
				_, _ = io.WriteString(c, "250-mx.test\r\n250 STARTTLS\r\n")
				if l, _ := r.ReadString('\n'); !strings.HasPrefix(l, "STARTTLS") {
					return
				}
				_, _ = io.WriteString(c, "220 go ahead\r\n")
				_ = tls.Server(c, cfg).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestTLSCommandSTARTTLS(t *testing.T) {
	t.Parallel()
	addr := smtpServer(t)
	code, out, errOut := execute("tls", addr, "--starttls", "smtp", "--checks", "tls.certificate", "-f", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var rep finding.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rep.Target, "smtp://"+addr) {
		t.Errorf("target %q", rep.Target)
	}
	found := false
	for _, o := range rep.Observations {
		found = found || o.Kind == "tls.connection"
	}
	if !found || len(rep.Checks) != 1 {
		t.Errorf("observations %+v checks %+v", rep.Observations, rep.Checks)
	}
	for _, f := range rep.Findings {
		if !strings.HasPrefix(f.Location.URL, "smtp://") {
			t.Errorf("finding location %q", f.Location.URL)
		}
	}
}

// TestTLSSeveralTargets: targets as arguments and from --targets, a report
// per target with --output-dir, formats that can't hold several reports
// refused on stdout, and a target that can't be scanned (a URL) not
// stopping the others.
func TestTLSSeveralTargets(t *testing.T) {
	t.Parallel()
	a, b := smtpServer(t), smtpServer(t)
	dir := t.TempDir()
	list := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(list, []byte("# mail servers\n"+b+"\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reports := filepath.Join(dir, "reports")
	if err := os.Mkdir(reports, 0o700); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := execute("tls", a, "--targets", list, "--starttls", "smtp", "--checks", "tls.certificate",
		"-f", "json", "--output-dir", reports)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, addr := range []string{a, b} {
		raw, err := os.ReadFile(filepath.Join(reports, reportName(addr, "json"))) //nolint:gosec // the test's own temporary directory
		if err != nil {
			t.Fatal(err)
		}
		var rep finding.Report
		if err := json.Unmarshal(raw, &rep); err != nil || !strings.HasPrefix(rep.Target, "smtp://"+addr) {
			t.Errorf("%s: target %q, %v", addr, rep.Target, err)
		}
	}
	if code, _, errOut := execute("tls", a, b, "--starttls", "smtp", "-f", "json"); code == 0 || !strings.Contains(errOut, "--output-dir") {
		t.Errorf("json for two targets on stdout: exit %d, %s", code, errOut)
	}
	code, out, errOut := execute("tls", a, "https://example.com", b, "--starttls", "smtp", "--checks", "tls.certificate", "-f", "jsonl")
	if code != ExitFailure || !strings.Contains(errOut, "1 of 3 targets could not be scanned") || !strings.Contains(out, a) ||
		!strings.Contains(out, b) {
		t.Errorf("a bad target among three: exit %d, stderr %s", code, errOut)
	}
}
