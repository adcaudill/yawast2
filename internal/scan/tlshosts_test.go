package scan

import (
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func TestHostConfigs(t *testing.T) {
	t.Parallel()
	rep := &finding.Report{Observations: []finding.Observation{
		{Kind: "tls.protocol", Subject: "a:443", Value: "TLS 1.2", Items: []string{"S1"}},
		{Kind: "tls.protocol", Subject: "a:443", Value: "TLS 1.3", Items: []string{"S2"}},
		{Kind: "tls.groups", Subject: "a:443", Value: "TLS 1.3", Items: []string{"x25519"}},
		{Kind: "tls.protocol", Subject: "b:443", Value: "TLS 1.2", Items: []string{"S1", "S3"}},
		{Kind: "http.origins", Subject: "a", Value: "ignored"},
	}}
	got := hostConfigs(rep)
	if len(got) != 2 || len(got["a:443"].Versions) != 2 || got["a:443"].Groups["TLS 1.3"][0] != "x25519" ||
		len(got["b:443"].Suites["TLS 1.2"]) != 2 {
		t.Errorf("%+v", got)
	}
	if hostPort(&url.URL{Scheme: "https", Host: "App.Example.com"}) != "app.example.com:443" {
		t.Error("hostPort")
	}
}

func TestTLSHostCheck(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		m    engine.Meta
		want bool
	}{
		{engine.Meta{ID: "tls.config", Tags: []string{"tls"}}, true},
		{engine.Meta{ID: "tls.opossum", Tags: []string{"tls", "http"}}, false},
		{engine.Meta{ID: "tls.hosts", Tags: []string{"tls", "http"}}, false},
		{engine.Meta{ID: "mail.transport", Tags: []string{"tls", "mail"}}, false},
		{engine.Meta{ID: "dns.caa", Tags: []string{"tls", "dns"}}, false},
	} {
		if TLSHostCheck(c.m) != c.want {
			t.Errorf("%s: %v", c.m.ID, !c.want)
		}
	}
}
