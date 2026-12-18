// Package software identifies products and versions from HTTP responses.
package software

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/phpinfo"
)

// Detection is a product version observed in a response.
type Detection struct {
	Product string // version-data key, e.g. "apache_httpd"
	Name    string // display name, e.g. "Apache HTTP Server"
	Version string
	Source  string // where it was seen, e.g. "Server header"
	Raw     string // the matched text
	// Distro is set when the banner shows an OS distribution package (e.g.
	// "Ubuntu"): distributions backport security fixes without changing the
	// upstream version number, so the version alone may overstate risk.
	Distro string
}

// DataKey returns the version-data key for a detection: its product,
// except for products whose releases the data tracks under two keys.
// Jenkins: weekly releases have two-part versions (2.594), LTS releases
// three (2.580.3).
func DataKey(product, version string) string {
	if product == "jenkins" && strings.Count(version, ".") == 1 {
		return "jenkins_weekly"
	}
	return product
}

// Names maps version-data keys to display names.
var Names = map[string]string{
	"apache_httpd":     "Apache HTTP Server",
	"nginx":            "nginx",
	"php":              "PHP",
	"iis":              "Microsoft IIS",
	"aspnet":           "ASP.NET",
	"aspnet_mvc":       "ASP.NET MVC",
	"apache_tomcat":    "Apache Tomcat",
	"wordpress":        "WordPress",
	"openssl":          "OpenSSL",
	"python":           "Python",
	"perl":             "Perl",
	"jenkins":          "Jenkins",
	"jenkins_weekly":   "Jenkins (weekly)",
	"kibana":           "Kibana",
	"jira":             "Jira",
	"confluence":       "Confluence",
	"apache_airflow":   "Apache Airflow",
	"apache_druid":     "Apache Druid",
	"apache_hugegraph": "Apache HugeGraph",
	"apache_ofbiz":     "Apache OFBiz",
	"apache_spark":     "Apache Spark",
	"apache_superset":  "Apache Superset",
	"grafana":          "Grafana",
	"jetty":            "Eclipse Jetty",
	"aiohttp":          "aiohttp",
	"nexus_repository": "Sonatype Nexus Repository",
}

// Categories classifies products for inventory (observations).
var Categories = map[string]string{
	"apache_httpd": "server", "nginx": "server", "iis": "server", "apache_tomcat": "server", "jetty": "server",
	"php": "language", "python": "language", "perl": "language",
	"aspnet": "framework", "aspnet_mvc": "framework", "aiohttp": "framework",
	"wordpress": "cms",
	"openssl":   "library",
	"jenkins":   "application", "jenkins_weekly": "application", "kibana": "application", "jira": "application", "confluence": "application",
	"apache_airflow": "application", "apache_druid": "application", "apache_hugegraph": "application", "apache_ofbiz": "application", "apache_spark": "application", "apache_superset": "application", "grafana": "application", "nexus_repository": "application",
}

// serverTokens maps product tokens in Server and X-Powered-By headers,
// including the module and runtime tokens Apache appends (for example
// "Apache/2.4.41 (Unix) OpenSSL/1.1.1d mod_perl/2.0.11 Perl/v5.30.0").
var serverTokens = map[string]string{
	"apache":        "apache_httpd",
	"nginx":         "nginx",
	"php":           "php",
	"microsoft-iis": "iis",
	"openssl":       "openssl",
	"python":        "python",
	"perl":          "perl",
	"aiohttp":       "aiohttp",
	"nexus":         "nexus_repository",
}

var (
	// product/version tokens, e.g. "Apache/2.4.29", "PHP/7.2.24-0ubuntu0.18.04.1",
	// "Perl/v5.30.0" (the "v" is not part of the version).
	tokenRe = regexp.MustCompile(`([A-Za-z][\w.-]*)/v?(\d[\w.~+-]*)`)
	// Jetty's Server header: "Jetty(9.4.37.v20210219)", "Jetty(10.0.5)".
	jettyServer = regexp.MustCompile(`(Jetty\((\d+\.\d+\.\d+)[^)]*\))`)
	// distribution markers in banners or version suffixes. "fips" marks a
	// vendor (Red Hat family) OpenSSL build, which also backports fixes.
	distroRe = regexp.MustCompile(`(?i)\b(ubuntu|debian|deb\d+u\d+|red ?hat|centos|rocky|alma(?:linux)?|fedora|amazon|suse|el\d|alpine|freebsd|fips)\b`)

	// Banners on server-generated error pages.
	errorBanners = []struct {
		product string
		re      *regexp.Regexp
	}{
		{"nginx", regexp.MustCompile(`<center>(nginx/(\d[\d.]*)(?: \(([^)]*)\))?)</center>`)},
		{"apache_httpd", regexp.MustCompile(`<address>(Apache/(\d[\d.]*)(?: \(([^)]*)\))?[^<]*) Server at`)},
		{"apache_tomcat", regexp.MustCompile(`(Apache Tomcat/(\d[\d.]*)(?:\s*\((Ubuntu|Debian)\))?)`)},
		{"iis", regexp.MustCompile(`(Microsoft-IIS/(\d+\.\d+))`)},
	}

	ajsVersion     = regexp.MustCompile(`(?i)(<meta[^>]+name=["']ajs-version-number["'][^>]+content=["'](\d[\d.]*)["'])`)
	confluencePage = regexp.MustCompile(`(?i)<meta[^>]+name=["']confluence-|ajs-context-path["'][^>]+content=["'][^"']*/wiki|>Confluence<`)
	// Airflow 1.x's pages link the documentation of their release.
	// Grafana's pages carry their build in the boot data.
	grafanaVersion = regexp.MustCompile(`"buildInfo":\{[^}]*?("version":"(\d+\.\d+\.\d+)")`)
	// Superset's pages carry its version in their bootstrap data (HTML-escaped JSON).
	supersetVersion = regexp.MustCompile(`(&#34;version_string&#34;:\s*&#34;(\d+\.\d+[\d.]*)[^&]*&#34;)`)
	// Spark's web UIs show the version beside the logo.
	sparkVersion = regexp.MustCompile(`(<span class="version"[^>]*>(\d+\.\d+[\d.]*)</span>)`)
	// OFBiz's footer: its release (18.12 shows only the line).
	ofbizRelease = regexp.MustCompile(`Apache OFBiz\.</a>\s*(Release\s+(?:release)?(\d+\.\d+(?:\.\d+)?))`)
	// Druid's /status and HugeGraph's root name their version.
	druidStatus = regexp.MustCompile(`("version"\s*:\s*"(\d+\.\d+[\w.-]*)")`)
	airflowDocs = regexp.MustCompile(`<a href="(https://airflow\.apache\.org/docs/(\d+\.\d+[\d.]*))/?"`)
	wpGenerator = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["'](WordPress (\d[\d.]*))["']`)
	wpFeed      = regexp.MustCompile(`(<generator>https?://wordpress\.org/\?v=(\d[\d.]*)</generator>)`)
	wpReadme    = regexp.MustCompile(`(?s)WordPress.{0,200}?(Version (\d[\d.]*))`)
)

// Components returns the product/version tokens in a Server or
// X-Powered-By header value, in order: for Apache, the server and the
// modules and runtimes it lists.
func Components(header string) []string {
	return tokenRe.FindAllString(header, -1)
}

func distro(s string) string {
	if m := distroRe.FindString(s); m != "" {
		return m
	}
	return ""
}

// Identify returns products and versions disclosed by a response.
func Identify(ex *httpx.Exchange) []Detection {
	var out []Detection
	h := ex.Response.Header

	for _, hdr := range []string{"Server", "X-Powered-By"} {
		for _, v := range h.Values(hdr) {
			d := distro(v)
			for _, m := range tokenRe.FindAllStringSubmatch(v, -1) {
				product, ok := serverTokens[strings.ToLower(m[1])]
				if !ok {
					continue
				}
				dd := d
				if dd == "" {
					dd = distro(m[2])
				}
				out = append(out, Detection{Product: product, Version: m[2], Source: hdr + " header", Raw: m[0], Distro: dd})
			}
		}
	}
	// Jetty names itself "Jetty(9.4.37.v20210219)": the version without
	// its build date.
	if m := jettyServer.FindStringSubmatch(h.Get("Server")); m != nil {
		out = append(out, Detection{Product: "jetty", Version: m[2], Source: "Server header", Raw: m[1]})
	}
	// Applications that state their version in a header.
	for _, hv := range []struct{ header, product string }{{"X-Jenkins", "jenkins"}, {"Kbn-Version", "kibana"}} {
		if v := strings.TrimSpace(h.Get(hv.header)); v != "" {
			out = append(out, Detection{Product: hv.product, Version: v, Source: hv.header + " header", Raw: hv.header + ": " + v})
		}
	}
	if v := strings.TrimSpace(h.Get("X-AspNet-Version")); v != "" {
		out = append(out, Detection{Product: "aspnet", Version: v, Source: "X-AspNet-Version header", Raw: "X-AspNet-Version: " + v})
	}
	if v := strings.TrimSpace(h.Get("X-AspNetMvc-Version")); v != "" {
		out = append(out, Detection{Product: "aspnet_mvc", Version: v, Source: "X-AspNetMvc-Version header", Raw: "X-AspNetMvc-Version: " + v})
	}

	body := ex.Body
	// Server banners only count on error pages, where the server generated
	// the content; elsewhere they could be page text.
	if ex.Response.StatusCode >= 400 {
		for _, b := range errorBanners {
			if m := b.re.FindSubmatch(body); m != nil {
				d := Detection{Product: b.product, Version: string(m[2]), Source: "error page", Raw: string(m[1])}
				if len(m) > 3 {
					d.Distro = distro(string(m[3]))
				}
				out = append(out, d)
			}
		}
	}

	ct := strings.ToLower(h.Get("Content-Type"))
	if ex.Response.StatusCode < 400 {
		if strings.Contains(ct, "html") {
			// Atlassian's pages: the version and which product.
			if m := ajsVersion.FindSubmatch(body); m != nil {
				product := "jira"
				if confluencePage.Match(body) {
					product = "confluence"
				}
				out = append(out, Detection{Product: product, Version: string(m[2]), Source: "ajs-version-number meta tag", Raw: string(m[1])})
			}
			if m := grafanaVersion.FindSubmatch(body); m != nil {
				out = append(out, Detection{Product: "grafana", Version: string(m[2]), Source: "boot data", Raw: string(m[1])})
			}
			if m := supersetVersion.FindSubmatch(body); m != nil {
				out = append(out, Detection{Product: "apache_superset", Version: string(m[2]), Source: "bootstrap data", Raw: string(m[1])})
			}
			if m := sparkVersion.FindSubmatch(body); m != nil && bytes.Contains(body, []byte("spark-logo")) {
				out = append(out, Detection{Product: "apache_spark", Version: string(m[2]), Source: "web UI", Raw: string(m[1])})
			}
			if m := ofbizRelease.FindSubmatch(body); m != nil {
				out = append(out, Detection{Product: "apache_ofbiz", Version: string(m[2]), Source: "page footer", Raw: string(m[1])})
			}
			if m := airflowDocs.FindSubmatch(body); m != nil {
				out = append(out, Detection{Product: "apache_airflow", Version: string(m[2]), Source: "documentation link", Raw: string(m[1])})
			}
			if m := wpGenerator.FindSubmatch(body); m != nil {
				out = append(out, Detection{Product: "wordpress", Version: string(m[2]), Source: "generator meta tag", Raw: string(m[1])})
			}
			// A phpinfo() page states PHP's version where expose_php=Off
			// (the production default) hides it from headers.
			if phpinfo.Is(body) {
				if v := phpinfo.Details(body)["php_version"]; v != "" {
					out = append(out, Detection{Product: "php", Version: v, Source: "phpinfo() page", Raw: "PHP Version " + v, Distro: distro(v)})
				}
			}
			if strings.HasSuffix(strings.ToLower(ex.Request.URL.Path), "/wp-login.php") {
				if v := WPLoginVersion(body); v != "" {
					out = append(out, Detection{Product: "wordpress", Version: v, Source: "wp-login.php styles", Raw: "ver=" + v})
				}
			}
			if strings.HasSuffix(strings.ToLower(ex.Request.URL.Path), "/readme.html") {
				if m := wpReadme.FindSubmatch(body); m != nil {
					out = append(out, Detection{Product: "wordpress", Version: string(m[2]), Source: "readme.html", Raw: string(m[1])})
				}
			}
		}
		// Druid's /status: its version, and the modules it loaded.
		if strings.Contains(ct, "json") && strings.HasSuffix(ex.Request.URL.Path, "/status") && bytes.Contains(body, []byte(`"org.apache.druid.`)) {
			if m := druidStatus.FindSubmatch(body); m != nil {
				out = append(out, Detection{Product: "apache_druid", Version: string(m[2]), Source: "/status", Raw: string(m[1])})
			}
		}
		// HugeGraph Server describes itself at its root.
		if strings.Contains(ct, "json") && bytes.Contains(body, []byte(`"service":"hugegraph"`)) {
			if m := druidStatus.FindSubmatch(body); m != nil {
				out = append(out, Detection{Product: "apache_hugegraph", Version: string(m[2]), Source: "service description", Raw: string(m[1])})
			}
		}
		if strings.Contains(ct, "xml") {
			if m := wpFeed.FindSubmatch(body); m != nil {
				out = append(out, Detection{Product: "wordpress", Version: string(m[2]), Source: "feed generator", Raw: string(m[1])})
			}
		}
	}

	for i := range out {
		out[i].Name = Names[out[i].Product]
	}
	return out
}

var (
	wpLoginPage = regexp.MustCompile(`(?i)id="loginform"|name="log"|wp-submit`)
	// wpLoginStyle is the version on the core styles WordPress's sign-in
	// page loads: login.min.css?ver=6.4.2, or load-styles.php?...&ver=6.4.2.
	wpLoginStyle = regexp.MustCompile(`(?i)(?:wp-admin/css/login(?:\.min)?\.css|load-styles\.php)\?[^"'>]*?ver=(\d+\.\d+(?:\.\d+)?)`)
)

// WPLoginVersion returns the WordPress version wp-login.php's core styles
// show, or "".
func WPLoginVersion(body []byte) string {
	if !wpLoginPage.Match(body) {
		return ""
	}
	if m := wpLoginStyle.FindSubmatch(body); m != nil {
		return string(m[1])
	}
	return ""
}
