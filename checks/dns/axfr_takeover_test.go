package dnscheck

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// axfrServer answers zone transfers for zone over TCP with records.
func axfrServer(t *testing.T, zone string, records ...string) string {
	t.Helper()
	var rrs []dns.RR
	for _, r := range records {
		rr, err := dns.NewRR(r)
		if err != nil {
			t.Fatal(err)
		}
		rrs = append(rrs, rr)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{Listener: l, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if len(r.Question) == 0 || r.Question[0].Qtype != dns.TypeAXFR || r.Question[0].Name != dns.Fqdn(zone) {
				m := new(dns.Msg)
				m.SetRcode(r, dns.RcodeRefused)
				_ = w.WriteMsg(m)
				return
			}
			ch := make(chan *dns.Envelope)
			tr := new(dns.Transfer)
			go func() { _ = tr.Out(w, r, ch) }()
			ch <- &dns.Envelope{RR: rrs}
			close(ch)
			w.Hijack()
		})}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func TestZoneTransfer(t *testing.T) {
	soa := "open.test. 300 IN SOA ns1.open.test. admin.open.test. 1 7200 3600 1209600 300"
	port := axfrServer(t, "open.test", soa, "open.test. 300 IN A 192.0.2.1",
		"intranet.open.test. 300 IN A 10.0.0.5", "staging.open.test. 300 IN A 192.0.2.7", soa)
	prev := axfrPort
	axfrPort = port
	defer func() { axfrPort = prev }()

	dnsSrv := dnsxtest.Start(t, "open.test. 300 IN NS ns1.open.test.", "ns1.open.test. 300 IN A 127.0.0.1",
		"closed.test. 300 IN NS ns1.closed.test.", "ns1.closed.test. 300 IN A 127.0.0.1")
	settings := engine.Settings{DNS: dnsSrv.Client()}

	rep := enginetest.RunWith(t, "https://www.open.test/", engine.Safe, settings, ZoneTransfer{})
	f := enginetest.Find(rep, ruleZoneTransfer)
	if len(f) != 1 || f[0].Evidence.Data["names"] != "3" || !strings.Contains(f[0].Evidence.Data["example_names"], "intranet.open.test") {
		t.Fatalf("open: %+v", f)
	}
	// The server refuses transfers of other zones.
	if rep := enginetest.RunWith(t, "https://www.closed.test/", engine.Safe, settings, ZoneTransfer{}); len(rep.Findings) != 0 {
		t.Errorf("closed: %v", enginetest.RuleIDs(rep))
	}
}

// subdomains publishes names, as dns.subdomains would.
type subdomains []string

func (subdomains) Meta() engine.Meta {
	return engine.Meta{ID: "test.subdomains", Name: "subdomains", Description: "test", Phase: engine.PhaseRecon}
}

func (s subdomains) Run(_ context.Context, env *engine.Env) error {
	engine.Append(env.KB, facts.Subdomains, s...)
	return nil
}

func TestTakeover(t *testing.T) {
	dnsSrv := dnsxtest.Start(t,
		"example.com. 300 IN NS ns1.example.com.",
		"www.example.com. 300 IN CNAME old-app.azurewebsites.net.",
		"docs.example.com. 300 IN CNAME acme.github.io.",
		"acme.github.io. 300 IN A 185.199.108.153",
		"blog.example.com. 300 IN CNAME blog.lapsed-domain.com.",
		"shop.example.com. 300 IN CNAME acme.myshopify.com.",
		"acme.myshopify.com. 300 IN A 23.227.38.65",
		"api.example.com. 300 IN CNAME api.azurewebsites.net.",
		"api.azurewebsites.net. 300 IN A 20.0.0.1",
	)
	prev := takeoverFetch
	takeoverFetch = func(_ context.Context, _ *engine.Env, host string) (*httpx.Exchange, error) {
		body := "a working site"
		if host == "docs.example.com" {
			body = "<h1>404</h1><p><strong>There isn't a GitHub Pages site here.</strong></p>"
		}
		u, _ := url.Parse("https://" + host + "/")
		return &httpx.Exchange{Request: &http.Request{Method: "GET", URL: u}, Response: &http.Response{StatusCode: 404,
			Body: io.NopCloser(strings.NewReader(""))}, Body: []byte(body)}, nil
	}
	defer func() { takeoverFetch = prev }()

	rep := enginetest.RunWith(t, "https://www.example.com/", engine.Passive, engine.Settings{DNS: dnsSrv.Client()},
		subdomains{"docs.example.com", "blog.example.com", "shop.example.com", "api.example.com"}, Takeover{})
	got := map[string]map[string]string{}
	for _, f := range enginetest.Find(rep, ruleTakeover) {
		got[f.Key] = f.Evidence.Data
	}
	if d := got["www.example.com"]; d["service"] != "Microsoft Azure" || d["reason"] != "the service's name does not resolve" {
		t.Errorf("www: %v", d)
	}
	if d := got["docs.example.com"]; d["service"] != "GitHub Pages" || d["fingerprint"] == "" {
		t.Errorf("docs: %v", d)
	}
	if d := got["blog.example.com"]; d["domain"] != "lapsed-domain.com" {
		t.Errorf("blog: %v", d)
	}
	if len(got) != 3 {
		t.Errorf("findings: %v", got)
	}
}

// shared reads facts.Subdomains after dns.subdomains.
type shared struct{ got *[]string }

func (shared) Meta() engine.Meta {
	return engine.Meta{ID: "test.shared", Name: "shared", Description: "test", Phase: engine.PhaseDiscovery}
}

func (s shared) Run(_ context.Context, env *engine.Env) error {
	*s.got = engine.Slice(env.KB, facts.Subdomains)
	return nil
}

func TestSubdomainsKeepDanglingCNAMEs(t *testing.T) {
	dnsSrv := dnsxtest.Start(t, "plain.org. 300 IN A 198.51.100.9",
		"www.plain.org. 300 IN A 198.51.100.9", "blog.plain.org. 300 IN CNAME gone.lapsed.net.")
	var got []string
	rep := enginetest.RunWith(t, "https://plain.org/", engine.Safe, engine.Settings{DNS: dnsSrv.Client()},
		Subdomains{}, shared{&got})
	if strings.Join(got, " ") != "blog.plain.org www.plain.org" && strings.Join(got, " ") != "www.plain.org blog.plain.org" {
		t.Errorf("shared: %v", got)
	}
	for _, o := range enginetest.Observations(rep, "dns.subdomain") {
		if o.Subject == "blog.plain.org" && (o.Data["resolves"] != "false" || o.Data["cname"] != "gone.lapsed.net") {
			t.Errorf("blog: %+v", o)
		}
	}
}
