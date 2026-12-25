// Package scan turns a scan request (a target, a check selection, and
// options) into an engine run. It is shared by the command line (yawast
// scan, tls, dns) and the MCP server (yawast mcp), so both offer the same
// options from one table: a new scan setting is one entry in Options and
// one line in Prepare, and appears as a flag and in the MCP scan tool's
// schema without further changes.
package scan

import (
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/output"
	"github.com/adcaudill/yawast2/internal/starttls"
)

// Mode is the kind of scan, which decides how the target is read and which
// checks can run.
type Mode string

const (
	Web  Mode = "web"  // a website: yawast scan <url>
	TLS  Mode = "tls"  // any TLS service: yawast tls <host:port>
	DNS  Mode = "dns"  // a domain's DNS: yawast dns <domain>
	Mail Mode = "mail" // a domain's mail configuration: yawast mail <domain>
	SSH  Mode = "ssh"  // an SSH server: yawast ssh <host[:port]>
)

// Modes lists the modes.
var Modes = []Mode{Web, TLS, DNS, Mail, SSH}

// Kind is an option's value type.
type Kind int

const (
	String   Kind = iota
	Strings       // a list; on the command line, comma-separated or repeated
	Int           //
	Float         //
	Duration      // on the command line and over MCP, Go syntax: "30s", "5m"
	Bool          //
)

// Access says who may set an option.
type Access int

const (
	// Agent options can be set per scan by an MCP client, as well as on
	// the command line.
	Agent Access = iota
	// Operator options are set only by the person running yawast: on the
	// command line, or on yawast mcp's command line for every scan it runs.
	// They read local files or URLs, choose executables, set the proxy, or
	// control the request rate, none of which an agent should change.
	Operator
	// CLIOnly options are not offered by yawast mcp at all.
	CLIOnly
)

// Option is one scan setting.
type Option struct {
	Name    string // the flag, and the property of the MCP scan tool's options
	Short   string // one-letter flag, if any
	Kind    Kind
	Default any // string, []string, int, float64, time.Duration, or bool
	Usage   string
	Enum    []string // the allowed values of a String option ("" is always allowed)
	Modes   []Mode   // the modes it applies to; nil means all
	Access  Access
	// Repeat makes a Strings flag take one value per use, without splitting
	// at commas (headers contain commas).
	Repeat bool
}

// In reports whether the option applies to mode.
func (o Option) In(mode Mode) bool {
	if len(o.Modes) == 0 {
		return true
	}
	for _, m := range o.Modes {
		if m == mode {
			return true
		}
	}
	return false
}

var webOnly = []Mode{Web}

// Options are the scan settings. Selection (checks, tags, exclude, enable,
// level) and output (format, file, fail-on) are not options: they are
// fields of Request, or belong to the command line.
var Options = []Option{
	// Every mode.
	{Name: "proxy", Kind: String, Access: Operator,
		Usage: "proxy for HTTP requests: http://, https://, socks5:// (e.g. http://127.0.0.1:8080 for Burp); TLS checks always connect directly"},
	{Name: "client-cert", Kind: String, Access: Operator,
		Usage: "a TLS client certificate for mutual TLS: PEM (the certificate, and its key unless --client-key), or PKCS#12 (.p12, .pfx); presented to the target's host and --client-cert-host's, by the browser too"},
	{Name: "client-key", Kind: String, Access: Operator, Usage: "the PEM key of --client-cert, when it's in a file of its own"},
	{Name: "client-cert-password", Kind: String, Access: Operator,
		Usage: "the password of a PKCS#12 --client-cert (or set YAWAST_CLIENT_CERT_PASSWORD, which keeps it out of shell history)"},
	{Name: "client-cert-host", Kind: Strings, Access: Operator,
		Usage: "more hosts to present --client-cert to (host names, or *.example.com), beside the target's"},
	{Name: "user-agent", Kind: String, Usage: "User-Agent header (default: a current Chrome User-Agent naming yawast and its version)"},
	{Name: "rate", Kind: Float, Default: 20.0, Access: Operator, Usage: "maximum requests per second (0 for unlimited)"},
	{Name: "timeout", Kind: Duration, Default: 15 * time.Second, Usage: "per-request timeout"},
	{Name: "max-time", Kind: Duration, Default: time.Duration(0), Usage: "abort the scan after this duration (0 for no limit)"},
	{Name: "concurrency", Kind: Int, Default: 4, Usage: "number of checks run in parallel (1: one at a time)"},
	{Name: "debian-weak-keys", Kind: Strings, Access: Operator,
		Usage: "Debian's lists of weak RSA keys (CVE-2008-0166; the openssl-blacklist package's blacklist.RSA-* files, files or URLs), to check certificates and SSH host keys against"},
	{Name: "ct-watch", Kind: Bool, Modes: []Mode{Web, TLS},
		Usage: "look up the host's unexpired certificates in Certificate Transparency logs (sends the host name to SSLMate's " +
			"Cert Spotter API; set CERTSPOTTER_API_KEY for a higher rate limit) and report any its CAA records don't allow"},
	{Name: "trust-store", Kind: String, Default: "mozilla", Access: Operator,
		Usage: "roots for TLS certificate validation: mozilla (embedded, with distrust dates), system, or a file/URL in yawast's format"},
	{Name: "dns-server", Kind: Strings, Usage: "DNS resolver(s) for the DNS checks, host[:port] (default: the system's)"},
	{Name: "dkim-selector", Kind: Strings, Modes: []Mode{Web, DNS, Mail},
		Usage: "DKIM selectors to check besides common ones (selectors cannot be listed; see the DKIM-Signature s= tag of the domain's mail)"},

	// Websites.
	{Name: "header", Short: "H", Kind: Strings, Repeat: true, Modes: webOnly,
		Usage: "extra request header 'Name: value' (repeatable)"},
	{Name: "cookie", Kind: String, Modes: webOnly, Usage: "Cookie header value sent with every request"},
	{Name: "method", Kind: String, Modes: webOnly,
		Usage: "the target request's method, when it is not GET (default POST with --data); its parameters are tested first"},
	{Name: "data", Kind: String, Modes: webOnly,
		Usage: "the target request's body (form-urlencoded or JSON); its fields are tested first, as non-idempotent " +
			"parameters at --level intrusive unless --method says otherwise"},
	{Name: "content-type", Kind: String, Modes: webOnly,
		Usage: "the Content-Type of --data (default: application/json for a JSON body, else application/x-www-form-urlencoded)"},
	{Name: "param", Kind: Strings, Modes: webOnly,
		Usage: "test only parameters with these names (query, form, and JSON fields by path, such as filter.limit)"},
	{Name: "compliance", Kind: String,
		Usage: "frame the report by a compliance scheme's requirements (pci-dss, asvs, nist-800-53, owasp-top10, owasp-top10-2021, cwe-top25, owasp-api): each one a potential violation, tested without findings, not tested, or not testable from outside"},
	{Name: "profile", Kind: String, Enum: []string{"app"}, Modes: webOnly,
		Usage: "app: test the application only, for an app running in the CI job: skip deployment checks (TLS, DNS, HSTS, server banners, proxies and caches); a target on this machine is scanned without a rate limit with or without it"},
	{Name: "wait", Kind: Duration, Default: time.Duration(0), Modes: webOnly,
		Usage: "keep trying the target for up to this long before scanning (for CI jobs that just started the application), e.g. 60s"},
	{Name: "include-url", Kind: Strings, Modes: webOnly,
		Usage: "only request URLs on the target's site matching these: path prefixes (/api/) or re:regular expressions matched against the whole URL"},
	{Name: "exclude-url", Kind: Strings, Modes: webOnly,
		Usage: "never request URLs on the target's site matching these (path prefixes or re:regular expressions), such as /logout or /admin/delete"},
	{Name: "trace", Kind: String, Access: CLIOnly,
		Usage: "write every request the scan makes, and every one it held back, to this file, a JSON object a line: time, check, the input tested, method, URL, status, duration, size, error, and why a request wasn't sent (secrets redacted)"},
	{Name: "destructive", Kind: Bool, Default: false, Modes: webOnly, Access: Operator,
		Usage: "also crawl and test requests that look destructive (deleting data, changing passwords, paying, sending invitations, DELETE requests); only for disposable test systems"},
	{Name: "max-records", Kind: Int, Default: 0, Modes: webOnly,
		Usage: "make at most about this many new records (tickets, comments, books) through each form or API endpoint, for a cleaner target (0: no limit); tests past it aren't sent, and the report lists them"},
	{Name: "openapi", Kind: Strings, Modes: webOnly, Access: Operator,
		Usage: "OpenAPI or Swagger documents (file paths or URLs) whose operations to test, on the target whatever servers they name"},
	{Name: "wsdl", Kind: Strings, Modes: webOnly, Access: Operator,
		Usage: "WSDL documents (file paths or URLs) whose SOAP operations to test, on the target whatever addresses they name"},
	{Name: "graphql-schema", Kind: String, Modes: webOnly, Access: Operator,
		Usage: "a GraphQL schema (introspection JSON or SDL; a file path or URL) whose queries to test at --graphql-url"},
	{Name: "graphql-url", Kind: String, Modes: webOnly,
		Usage: "the GraphQL endpoint for --graphql-schema (default: /graphql on the target)"},
	{Name: "jsonrpc", Kind: Strings, Modes: webOnly,
		Usage: "JSON-RPC endpoints to test, as URLs or paths on the target (default: the target, common paths such as /rpc and /jsonrpc, and the calls the site's pages make)"},
	{Name: "jsonrpc-exclude-methods", Kind: Strings, Modes: webOnly,
		Usage: "JSON-RPC methods never to call, by name (glob patterns such as admin_* or *.delete*), beside those yawast judges destructive"},
	{Name: "grpc", Kind: Strings, Modes: webOnly,
		Usage: "gRPC servers to test, as URLs (https://api.example.com:443, http://10.0.0.5:50051 for cleartext) or host:port (default: the target, and gRPC-Web services its pages call)"},
	{Name: "grpc-proto", Kind: Strings, Modes: webOnly, Access: Operator,
		Usage: "the gRPC schema, for servers without reflection: .proto files (imports found beside them) or descriptor sets (protoc --descriptor_set_out, buf build -o)"},
	{Name: "grpc-exclude-methods", Kind: Strings, Modes: webOnly,
		Usage: "gRPC methods never to call, by name or package.Service/Method (glob patterns such as *Admin* or billing.*), beside those yawast judges destructive"},
	{Name: "mcp", Kind: Strings, Modes: webOnly,
		Usage: "MCP servers to test, as URLs or paths on the target (default: the target and common paths such as /mcp and /sse)"},
	{Name: "mcp-exclude-tools", Kind: Strings, Modes: webOnly,
		Usage: "MCP tools never to call, by name (glob patterns such as delete_* or *admin*), beside those yawast judges destructive"},
	{Name: "max-pages", Kind: Int, Default: engine.DefaultMaxPages, Modes: webOnly, Usage: "maximum pages to crawl"},
	{Name: "time-delay", Kind: Duration, Default: 3 * time.Second, Modes: webOnly,
		Usage: "delay requested by time-based injection payloads (whole seconds)"},
	{Name: "oob", Kind: String, Modes: webOnly, Access: Operator,
		Usage: "out-of-band testing: payloads name hosts on an interactsh server, and what the target sends them is reported; \"public\" (ProjectDiscovery's oast.* servers, a third party) or the URL of your own interactsh-server (default: off)"},
	{Name: "oob-token", Kind: String, Modes: webOnly, Access: Operator,
		Usage: "the token your interactsh-server wants (or set YAWAST_OOB_TOKEN)"},
	{Name: "oob-domain", Kind: String, Modes: webOnly, Access: Operator,
		Usage: "the domain your interactsh-server answers for, when --oob reaches it by another name (an address, a forwarded port)"},
	{Name: "oob-wait", Kind: Duration, Default: 10 * time.Second, Modes: webOnly, Access: Operator,
		Usage: "how long to keep watching for out-of-band interactions after the checks are done"},
	{Name: "username", Kind: Strings, Modes: webOnly, Usage: "known-valid username(s), tried first by user-enumeration checks; password reset forms are tried only with these"},
	{Name: "versions", Kind: String, Default: "embedded", Modes: webOnly, Access: Operator,
		Usage: "software version data: embedded, latest (download), a file path, or a URL"},
	{Name: "files-wordlist", Kind: String, Modes: webOnly, Access: Operator,
		Usage: "file names for discovery.wordlist.files instead of the embedded list: a file path or URL (enable the check with --enable)"},
	{Name: "dirs-wordlist", Kind: String, Modes: webOnly, Access: Operator,
		Usage: "directory names for discovery.wordlist.dirs instead of the embedded list: a file path or URL (enable the check with --enable)"},
	{Name: "asn-data", Kind: String, Default: "embedded", Modes: []Mode{Web, DNS}, Access: Operator,
		Usage: "IP-to-ASN data for network owners: embedded, a file path, or a URL (iptoasn.com's ip2asn-combined.tsv.gz or yawast's compact format)"},
	{Name: "retire", Kind: String, Default: "embedded", Modes: webOnly, Access: Operator,
		Usage: "Retire.js vulnerable-library data: embedded, latest (download), a file path, or a URL"},
	{Name: "browser", Kind: String, Modes: webOnly, Access: Operator,
		Usage: "Chrome or Chromium executable for browser-based checks (default: found automatically)"},
	{Name: "login-user", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "sign in as this user before crawling, through the headless browser (an authenticated scan)"},
	{Name: "login-password", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "the password for --login-user (or set YAWAST_LOGIN_PASSWORD, which keeps it out of shell history)"},
	{Name: "login-user2", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "a second account, to test whether it can reach the pages --login-user's account sees as its own: a peer, or one with less access, never an administrator (who may see everything)"},
	{Name: "login-password2", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "the password for --login-user2 (or set YAWAST_LOGIN_PASSWORD2)"},
	{Name: "login-1password", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "a 1Password item (ID, name, or op://Vault/Item) to sign in with: its username, password, and one-time password, read with the 1Password CLI (op); --login-user and --login-password win"},
	{Name: "login-1password2", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "a 1Password item for the second account (--login-user2)"},
	{Name: "login-url", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "the sign-in page for --login-user (default: the target page or a usual sign-in path)"},
	{Name: "login-check-url", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "a page that needs the session, requested to confirm it was lost before signing in again (default: inferred from the scan)"},
	{Name: "logged-in-match", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "a regular expression matching --login-check-url while signed in (such as Sign out)"},
	{Name: "logged-out-match", Kind: String, Modes: webOnly, Access: CLIOnly,
		Usage: "a regular expression matching pages (or redirects) shown when the session is lost (such as Your session has expired)"},
	{Name: "stack", Kind: String, Default: "auto", Enum: []string{"auto", "off"}, Modes: webOnly,
		Usage: "skip probes the identified technology stack rules out (thousands of .php guesses on an ASP.NET site, " +
			"Windows payloads on Linux): auto, or off to send them all"},
	{Name: "assume", Kind: Strings, Modes: webOnly,
		Usage: "technologies the scan cannot see, such as behind a CDN: php, aspnet, java, linux, windows, mysql, ... " +
			"(or dimension:name, e.g. server:nginx)"},
	{Name: "php-page", Kind: String, Modes: webOnly,
		Usage: "a PHP script (path or URL) for the PHP-FPM CVE-2019-11043 check, in addition to those found by crawling " +
			"(enable the check with --enable apps.php-fpm)"},
	{Name: "idle-timeout", Kind: Duration, Default: 15 * time.Minute, Modes: webOnly,
		Usage: "how long the opt-in idle session test (--enable auth.idle-timeout) leaves a session unused before checking " +
			"it ended; the scan takes at least this long"},
	{Name: "tls-hosts", Kind: String, Default: "target", Enum: []string{"target", "all"}, Modes: webOnly,
		Usage: "which hosts' TLS to check: target, or all of the application's own hosts the crawl finds (its API, asset, " +
			"and login hosts in the target's domain), reporting those configured differently; third-party hosts aren't scanned"},
	{Name: "render", Kind: String, Default: "auto", Enum: []string{"auto", "always", "never"}, Modes: webOnly,
		Usage: "load client-rendered pages (JavaScript applications) in a headless browser to find their links and forms: " +
			"auto (when a page needs it and a browser is found), always, or never"},

	// Mail domains.
	{Name: "max-mx", Kind: Int, Default: 10, Modes: []Mode{Mail}, Usage: "scan at most this many MX hosts (each set of addresses once)"},
	{Name: "mx-tls", Kind: String, Default: "auto", Enum: []string{"auto", "all", "none"}, Modes: []Mode{Mail},
		Usage: "check the TLS configuration of MX hosts: auto (those not run by a hosted provider such as Google " +
			"Workspace or Microsoft 365, whose TLS the provider manages), all, or none (their SMTP service is checked either way)"},

	// TLS services.
	{Name: "starttls", Kind: String, Modes: []Mode{TLS},
		Usage: "upgrade to TLS in-band with this protocol: " + strings.Join(starttls.Names(), ", ")},
	{Name: "mail-domain", Kind: String, Modes: []Mode{TLS},
		Usage: "email domain for the mail transport checks (default: the host's registrable domain)"},
}

// Lookup returns the named option.
func Lookup(name string) (Option, bool) {
	for _, o := range Options {
		if o.Name == name {
			return o, true
		}
	}
	return Option{}, false
}

// Formats are the output formats, for the command line.
var Formats = output.Formats
