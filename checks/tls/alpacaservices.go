package tlscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/starttls"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleALPACACrossService = "tls.alpaca.cross-service"

func init() { engine.Register(ALPACAServices{}) }

// alpacaServices are the FTP and mail services ALPACA redirects a browser
// to, on their usual ports: STARTTLS ("" proto for direct TLS).
var alpacaServices = []struct{ port, proto string }{
	{"21", "ftp"}, {"990", ""}, {"25", "smtp"}, {"587", "smtp"}, {"465", ""},
	{"143", "imap"}, {"993", ""}, {"110", "pop3"}, {"995", ""},
}

// ALPACAServices looks for what ALPACA needs beside a website: another TLS
// service on the same host (FTP or mail) whose certificate browsers would
// accept for the site's name, and which completes a handshake that offers
// only HTTP in ALPN (a strict non-HTTP server refuses it). A man in the
// middle could then send a browser's connection for the site to that
// service: with FTP, to have it store or return a file the attacker
// chose, as content of the site's origin. One handshake per port, with
// the site's name.
type ALPACAServices struct{}

func (ALPACAServices) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.alpaca-services",
		Name: "ALPACA across the host's services",
		Description: "Connects to the host's FTP and mail TLS ports and reports one whose certificate is valid for the " +
			"site and which accepts a handshake for HTTP (the ALPACA cross-protocol attack's preconditions).",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Safe,
		Tags:          []string{"tls", "http"}, // the site's other services: not run by yawast tls
		Rules:         []string{ruleALPACACrossService},
	}
}

func (ALPACAServices) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "https" {
		return nil
	}
	host := env.Target.Hostname()
	if net.ParseIP(host) != nil {
		return nil // no name for a certificate to match
	}
	store, err := trustStore(env) // Mozilla's, unless --trust-store names another
	if err != nil {
		return nil
	}
	type hit struct{ service, names string }
	var mu sync.Mutex
	var hits []hit
	var wg sync.WaitGroup
	for _, s := range alpacaServices {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			addr := net.JoinHostPort(host, s.port)
			var prepare func(context.Context, net.Conn) (net.Conn, error)
			if s.proto != "" {
				prepare = func(ctx context.Context, c net.Conn) (net.Conn, error) {
					return starttls.UpgradeConn(ctx, c, s.proto, host)
				}
			}
			cfg := &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS10,
				InsecureSkipVerify: true} //nolint:gosec // verified below, against the site's name
			st, err := env.HTTP.TLSHandshakeWith(sctx, addr, cfg, prepare)
			if err != nil || len(st.PeerCertificates) == 0 {
				return // closed, no TLS, or strict (no_application_protocol)
			}
			leaf := st.PeerCertificates[0]
			inter := x509.NewCertPool()
			for _, c := range st.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: store.Pool, Intermediates: inter}); err != nil {
				return // browsers wouldn't accept it for the site
			}
			name := map[string]string{"990": "ftps", "465": "smtps", "993": "imaps", "995": "pop3s"}[s.port] + " (" + s.port + ")"
			if s.proto != "" {
				name = s.proto + " (" + s.port + ", STARTTLS)"
			}
			mu.Lock()
			hits = append(hits, hit{name, strings.Join(leaf.DNSNames, ", ")})
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(hits) == 0 {
		return nil
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].service < hits[j].service })
	var services []string
	data := map[string]string{"how": "a TLS handshake offering only http/1.1 in ALPN, with the site's name, completed, " +
		"with a certificate trusted for the site's name"}
	for _, h := range hits {
		services = append(services, h.service)
		data[h.service] = h.names
	}
	data["services"] = strings.Join(services, ", ")
	emit(env, finding.Finding{RuleID: ruleALPACACrossService, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: env.Target.String()},
		Evidence: finding.Evidence{Highlight: data["services"], Data: data}})
	return nil
}
