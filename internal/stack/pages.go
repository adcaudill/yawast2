package stack

import (
	"net/http"
	"regexp"
	"strings"
)

// proxyEdges are reverse proxies, load balancers, and gateways recognized
// by headers they add, beyond the CDNs in edges: like them, they mean the
// Server header (and the OS it implies) may be theirs, not the origin's.
var proxyEdges = []struct {
	name  string
	match func(h http.Header) string
}{
	{"envoy", func(h http.Header) string {
		if strings.EqualFold(h.Get("Server"), "envoy") {
			return "Server: envoy"
		}
		return present(h, "X-Envoy-Upstream-Service-Time")
	}},
	{"aws-alb", func(h http.Header) string { return serverPrefix(h, "awselb/") }},
	{"azure-application-gateway", func(h http.Header) string { return serverPrefix(h, "Microsoft-Azure-Application-Gateway") }},
	{"google-cloud-load-balancer", func(h http.Header) string {
		if strings.EqualFold(h.Get("Server"), "Google Frontend") || viaHas(h, "google") {
			return "Google front end headers"
		}
		return ""
	}},
	{"squid", func(h http.Header) string {
		if s := serverPrefix(h, "squid"); s != "" {
			return s
		}
		if viaHas(h, "squid") || strings.Contains(strings.ToLower(h.Get("X-Cache")), " from ") {
			return "Squid headers (Via, X-Cache)"
		}
		return present(h, "X-Squid-Error")
	}},
	{"traffic-server", func(h http.Header) string {
		if s := serverPrefix(h, "ATS/"); s != "" {
			return s
		}
		if viaHas(h, "apachetrafficserver") {
			return "Via: " + h.Get("Via")
		}
		return ""
	}},
	{"kong", func(h http.Header) string {
		if viaHas(h, "kong/") {
			return "Via: " + h.Get("Via")
		}
		return present(h, "X-Kong-Upstream-Latency")
	}},
	{"heroku-router", func(h http.Header) string {
		if viaHas(h, "vegur") {
			return "Via: " + h.Get("Via")
		}
		return ""
	}},
	// Any other Via: RFC 9110 has every proxy add one.
	{"proxy", func(h http.Header) string {
		v := strings.ToLower(h.Get("Via"))
		if v == "" {
			return ""
		}
		for _, known := range []string{"varnish", "squid", "google", "apachetrafficserver", "kong/", "vegur", "cloudfront"} {
			if strings.Contains(v, known) {
				return ""
			}
		}
		return "Via: " + h.Get("Via")
	}},
}

func serverPrefix(h http.Header, prefix string) string {
	if s := h.Get("Server"); strings.HasPrefix(strings.ToLower(s), strings.ToLower(prefix)) {
		return "Server: " + s
	}
	return ""
}

func viaHas(h http.Header, token string) bool {
	return strings.Contains(strings.ToLower(strings.Join(h.Values("Via"), ", ")), token)
}

func init() { edges = append(edges, proxyEdges...) }

// errorPage is a component's default error page: the server (or proxy)
// that generated it, and what it implies.
type errorPage struct {
	name     string
	re       *regexp.Regexp
	server   string // Server dimension
	edge     string // Edge dimension: a proxy's own page
	language string
	fw       string
	os       string
}

// errorPages are default error pages, as their components generate them.
// Go's "404 page not found" isn't one: Traefik, a proxy, sends it too.
// A page names the component that answered: the origin, or a proxy in
// front of it, so a server's page is firm evidence (it keeps that server
// in, and excludes nothing by itself), and a proxy's is certain evidence of
// the proxy.
var errorPages = []errorPage{
	{name: "nginx error page", re: regexp.MustCompile(`<hr><center>nginx(?:/[\d.]+)?(?: \([^)]*\))?</center>`), server: "nginx"},
	{name: "OpenResty error page", re: regexp.MustCompile(`<hr><center>openresty`), server: "nginx"},
	{name: "Apache httpd error page", re: regexp.MustCompile(`(?s)<title>\d{3} [^<]*</title>.*?(?:<address>Apache|was not found on this server\.</p>|You don't have permission to access)`), server: "apache"},
	{name: "IIS error page", re: regexp.MustCompile(`<title>IIS \d+\.\d+ Detailed Error|HTTP Error \d{3}\.\d+ - |<h2>The page cannot be displayed because an internal server error has occurred\.</h2>`), server: "iis", os: "windows"},
	{name: "Tomcat error page", re: regexp.MustCompile(`Apache Tomcat/\d+\.\d+|<title>HTTP Status \d{3} [–-] [^<]*</title>\s*<style type="text/css">(?:body|h1|H1) \{font-family:Tahoma,Arial,sans-serif`), server: "tomcat", language: "java"},
	{name: "LiteSpeed error page", re: regexp.MustCompile(`Proudly powered by\s*<a[^>]*>LiteSpeed Web Server`), server: "litespeed"},
	{name: "ASP.NET error page", re: regexp.MustCompile(`Server Error in '/[^']*' Application`), language: "aspnet", os: "windows"},
	{name: "Express error page", re: regexp.MustCompile(`<pre>Cannot (?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) /`), language: "node", fw: "express"},
	{name: "Spring Boot error page", re: regexp.MustCompile(`<h1>Whitelabel Error Page</h1>`), language: "java", fw: "spring"},
	{name: "Werkzeug error page", re: regexp.MustCompile(`The requested URL was not found on the server\. If you entered the URL manually please check your spelling and try again\.`), server: "werkzeug", language: "python"},
	{name: "Django error page", re: regexp.MustCompile(`<title>Page not found at /|You're seeing this error because you have <code>DEBUG = True</code>`), language: "python", fw: "django"},
	{name: "Rails error page", re: regexp.MustCompile(`The page you were looking for doesn't exist\.`), language: "ruby", fw: "rails"},
	// JSON errors, as the frameworks behind APIs write them.
	{name: "FastAPI validation error", re: regexp.MustCompile(`\A\{"detail":\s*\[\{"type":\s*"[a-z_.]+",\s*"loc":\s*\["(?:body|query|path|header|cookie)"`), language: "python"},
	{name: "Spring Boot JSON error", re: regexp.MustCompile(`\A\{"timestamp":\s*(?:"[^"]+"|\d+),\s*"status":\s*\d{3},\s*"error":\s*"[^"]+",.*"path":\s*"`), language: "java", fw: "spring"},
	{name: "NestJS JSON error", re: regexp.MustCompile(`"message":\s*"Cannot (?:GET|POST|PUT|DELETE|PATCH) /[^"]*",\s*"error":\s*"Not Found",\s*"statusCode":\s*404`), language: "node"},
	{name: "ASP.NET Core problem details", re: regexp.MustCompile(`"type":\s*"https://tools\.ietf\.org/html/rfc\d+[^"]*",.*"traceId":\s*"00-[0-9a-f]{32}-`), language: "aspnet"},
	// Proxies' own pages.
	{name: "HAProxy error page", re: regexp.MustCompile(`<html><body><h1>\d{3} [^<]+</h1>\n(?:No server is available to handle this request|Your browser sent an invalid request|The server didn't respond in time|Request forbidden by administrative rules)`), edge: "haproxy"},
	{name: "Envoy error", re: regexp.MustCompile(`\A(?:upstream connect error or disconnect/reset before headers|no healthy upstream|upstream request timeout)`), edge: "envoy"},
	{name: "Varnish error page", re: regexp.MustCompile(`<title>\d{3} [^<]*</title>[\s\S]*Guru Meditation`), edge: "varnish"},
	{name: "Squid error page", re: regexp.MustCompile(`Generated [^<]* by [^<]* \(squid/[\d.]+\)`), edge: "squid"},
}

// ErrorPageComponent returns the component whose default error page body
// is, by its name, and its dimension (server or edge), or "" when none
// matches.
func ErrorPageComponent(body []byte) (name, dim, value string) {
	for _, e := range errorPages {
		if e.re.Match(body) {
			switch {
			case e.edge != "":
				return e.name, Edge, e.edge
			case e.server != "":
				return e.name, Server, e.server
			case e.language != "":
				return e.name, Language, e.language
			}
		}
	}
	return "", "", ""
}

// fromErrorPage adds what a default error page shows.
func (p *Profile) fromErrorPage(body []byte, ev func(string) Evidence) {
	for _, e := range errorPages {
		if (e.server == "" && e.edge == "" && e.language == "") || !e.re.Match(body) {
			continue
		}
		if e.edge != "" {
			p.Add(Edge, e.edge, Certain, ev(e.name))
		}
		if e.server != "" {
			p.Add(Server, e.server, Firm, ev(e.name))
		}
		if e.language != "" {
			p.Add(Language, e.language, Firm, ev(e.name))
		}
		if e.fw != "" {
			p.Add(Framework, e.fw, Firm, ev(e.name))
		}
		if e.os != "" {
			p.Add(OS, e.os, Firm, ev(e.name))
		}
	}
}

// ServerComponent returns the component a response's headers name: a
// proxy or CDN by its headers (when edgesToo), or the server in the Server
// header; "" when none.
func ServerComponent(h http.Header, edgesToo bool) (dim, value, by string) {
	if edgesToo {
		for _, e := range edges {
			if s := e.match(h); s != "" {
				return Edge, e.name, s
			}
		}
	}
	server := h.Get("Server")
	ls := strings.ToLower(server)
	for _, sp := range serverProducts {
		if ls != "" && strings.Contains(ls, sp.token) {
			return Server, sp.server, "Server: " + server
		}
	}
	return "", "", ""
}
