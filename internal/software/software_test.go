package software

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
)

func exchange(path, body string) *httpx.Exchange {
	u, _ := url.Parse("https://x.test" + path)
	ct := "text/html"
	if strings.HasPrefix(body, "{") {
		ct = "application/json"
	}
	return &httpx.Exchange{
		Request:  &http.Request{Method: "GET", URL: u},
		Response: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {ct}}},
		Body:     []byte(body),
	}
}

func TestIdentifyPages(t *testing.T) {
	for _, tt := range []struct{ path, body, product, version string }{
		{"/wp-login.php", `<link rel='stylesheet' href='https://x.test/wp-admin/load-styles.php?c=0&amp;dir=ltr&amp;load%5Bchunk_0%5D=dashicons,buttons&amp;ver=6.4.2' />` +
			`<form name="loginform" id="loginform">`, "wordpress", "6.4.2"},
		{"/wp-login.php", `<link href="/wp-admin/css/login.min.css?ver=5.8.1"><input name="log">`, "wordpress", "5.8.1"},
		{"/admin/", `<title>Airflow - DAGs</title><a href="https://airflow.apache.org/docs/1.10.10">Docs</a>`, "apache_airflow", "1.10.10"},
		{"/status", `{"version":"0.20.0","modules":[{"name":"org.apache.druid.common.aws.AWSModule"}]}`, "apache_druid", "0.20.0"},
		{"/", `{"service":"hugegraph","version":"1.2.0","doc":"https://hugegraph.apache.org/docs/"}`, "apache_hugegraph", "1.2.0"},
		{"/webtools/control/main", `<a href="http://ofbiz.apache.org" target="_blank">Apache OFBiz.</a> Release
            17.12.01 </span>`, "apache_ofbiz", "17.12.01"},
		{"/", `<img src="/static/spark-logo-77x50px-hd.png" /><span class="version" style="margin-right: 15px;">3.2.1</span>`, "apache_spark", "3.2.1"},
		{"/login/", `<title>Superset</title><input id="app" data-bootstrap="{&#34;common&#34;: {&#34;version_string&#34;: &#34;2.0.1&#34;}}">`, "apache_superset", "2.0.1"},
		{"/login", `<script>window.grafanaBootData = {"settings":{"buildInfo":{"commit":"c3cc4da7a5","hideVersion":false,"version":"8.2.6"}}}</script>`, "grafana", "8.2.6"},
		{"/info.php", `<title>PHP 7.4.3 - phpinfo()</title><h1 class="p">PHP Version 7.4.3-4ubuntu2.19</h1>`, "php", "7.4.3-4ubuntu2.19"},
	} {
		var got []string
		for _, d := range Identify(exchange(tt.path, tt.body)) {
			if d.Product == tt.product && d.Version == tt.version {
				got = append(got, d.Version)
			}
		}
		if len(got) == 0 {
			t.Errorf("%s: no %s %s in %+v", tt.path, tt.product, tt.version, Identify(exchange(tt.path, tt.body)))
		}
	}
	// Another site's page with a ver= parameter is not WordPress's sign-in.
	if v := WPLoginVersion([]byte(`<link href="/css/login.css?ver=2.1">`)); v != "" {
		t.Errorf("not a WordPress sign-in: %q", v)
	}
}

func TestIdentifyJetty(t *testing.T) {
	for server, want := range map[string]string{"Jetty(9.4.37.v20210219)": "9.4.37", "Jetty(10.0.5)": "10.0.5", "Jetty": ""} {
		ex := &httpx.Exchange{Response: &http.Response{StatusCode: 200, Header: http.Header{"Server": {server}}}}
		got := ""
		for _, d := range Identify(ex) {
			if d.Product == "jetty" {
				got = d.Version
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", server, got, want)
		}
	}
}

func TestIdentifyAiohttp(t *testing.T) {
	ex := &httpx.Exchange{Response: &http.Response{StatusCode: 200, Header: http.Header{"Server": {"Python/3.11 aiohttp/3.9.1"}}}}
	got := ""
	for _, d := range Identify(ex) {
		if d.Product == "aiohttp" {
			got = d.Version
		}
	}
	if got != "3.9.1" {
		t.Errorf("aiohttp: %q", got)
	}
}
