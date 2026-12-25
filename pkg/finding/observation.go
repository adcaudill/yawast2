package finding

// Observation is information about the target that is not a problem in
// itself: the technologies it runs, the HTTP methods it allows, what the
// crawl covered. Observations give findings context and let tools build an
// inventory; they never affect --fail-on and are not part of SARIF results.
type Observation struct {
	// Kind is one of ObservationKinds.
	Kind    string `json:"kind"`
	CheckID string `json:"check_id"`
	// Subject is what the observation is about: a product, a URL, the site.
	Subject string `json:"subject"`
	// Value is the main value, such as a version or a header value.
	Value string `json:"value,omitempty"`
	// Items holds list values, such as allowed methods or script URLs.
	Items []string          `json:"items,omitempty"`
	Data  map[string]string `json:"data,omitempty"`
}

// ObservationKinds lists the kinds of observation a report can contain, with
// what each records. Checks declare the kinds they produce (engine.Meta).
var ObservationKinds = map[string]string{
	"technology": "A product the site uses. Subject: the product; Value: its version, if shown. Data: " +
		"category (server, language, framework, cms, library, waf, cdn, waf/cdn), source (how it was " +
		"recognized), url, and status: for versions checked against the version data, current, outdated, " +
		"unsupported, or unknown, with latest and end_of_life (the last day the release line is supported), when known; for JavaScript libraries, vulnerable or no known vulnerabilities.",
	"http.not-found": "How the server answers requests for paths that don't exist. Subject: the site; Value: " +
		"\"404\", \"other errors\" (403, 400, ...), or \"soft 404\" when it answers a success status (so file discovery compares pages with its " +
		"not-found page). Data: file, dotfile, and directory: the status for a random name of each form.",
	"ssh.server": "An SSH server's identification (yawast ssh). Subject: host:port; Value: its software (openssh, dropbear, " +
		"libssh, ...); Data: banner, protocol, software, version, comments, and before_banner (lines sent before it). Added in schema 1.7.0.",
	"ssh.algorithms": "An SSH server's key exchange offer (yawast ssh). Subject: host:port; Data: kex, host_key, ciphers, macs, " +
		"and compression, each a comma-separated list. Added in schema 1.7.0.",
	"ssh.hostkey": "One of an SSH server's host keys (yawast ssh). Subject: host:port; Value: its type; Data: type, " +
		"fingerprint (SHA256, as ssh-keygen shows it), and bits. Added in schema 1.7.0.",
	"ssh.auth": "The authentication methods an SSH server offers a user (yawast ssh), learned without sending a credential. " +
		"Subject: host:port; Items: the methods; Data: methods, user (the name asked about), banner (shown before signing in), " +
		"and prompts (keyboard-interactive's). Added in schema 1.7.0.",
	"payment.scripts": "The scripts a payment page loads (http.payment): its inventory, as PCI DSS 6.4.3 asks. Subject: the " +
		"page's URL; Items: each script's URL, marked as this site's, the payment provider's, with integrity, or without; " +
		"Data: payment (card fields, or an embedded payment form) and inline_scripts (how many). Added in schema 1.7.0.",
	"network.port": "An open TCP port (network.ports, off by default). Subject: address:port; Value: the port's usual " +
		"service. Data: service (its description), host.",
	"hsts.preload": "Whether the domain is on the browsers' HSTS preload list (http.hsts.preload, off by default). " +
		"Subject: the domain; Value: hstspreload.org's status (preloaded, pending, unknown, ...).",
	"injection.inputs": "Cookies and headers the application reads, found by changing them (discovery.inputs), " +
		"which the injection checks test. Subject: the site; Items: \"cookie name @ path\" or \"header name @ path\".",
	"injection.scripted-forms": "What the scripts of forms on ordinary pages would send, found by pressing their buttons with every request " +
		"held in the browser (discovery.scripted-forms). Subject: the site; Items: \"location name @ method path\"; Data[forms]: forms pressed.",
	"wordpress.rest": "A WordPress site's plugin REST routes, from its API index, fetched as pages; their declared parameters " +
		"are injection points.",
	"injection.params": "Query parameters and form fields pages read that nothing on the site shows, found by sending " +
		"names in batches (discovery.params), which the injection checks test. Subject: the site; Items: \"METHOD path " +
		"name (reflected or changes the page)\".",
	"http.methods": "HTTP methods the server allows. Subject: the URL; Value: \"advertised\" (its Allow or Public header, to OPTIONS) " +
		"or \"accepted\" (methods that change nothing, tried by http.methods.probe); Items: the methods. Data: source.",
	"hsts":                "The site's Strict-Transport-Security policy. Subject: the URL; Value: the header. Data: max_age, include_subdomains, preload.",
	"third-party.scripts": "Scripts loaded from other origins. Subject: the site; Items: script URLs. Data: origins.",
	"privacy.consent": "The site's cookie banner (privacy.leaks), which the check accepts so that what waits for consent loads. " +
		"Subject: the site; Value: \"accepted\" or \"not accepted\" (what waits for it, if anything does, wasn't tested); Items: each page that " +
		"showed it, with the button pressed and the consent tool, when known.",
	"privacy.destinations": "Third parties (and vendors' endpoints proxied through the site) the pages sent requests to " +
		"(privacy.leaks). Subject: the site; Value: how many; Items: \"vendor (category): the kinds of data yawast found " +
		"in what it received\".",
	"privacy.hashed-identifier": "A SHA-256 hash of what was typed into a field, sent to a third party (ad pixels' and " +
		"analytics' matching). Subject: the vendor; Value: the kind of data. Data: category, host, field, page, hash, where.",
	"crawl":            "What the crawl covered. Subject: the site. Data: pages, linked_paths, forms, injection_points, max_pages, stopped_at_limit.",
	"injection.points": "Parameters the injection checks can test. Subject: the site; Items: \"METHOD path parameter (location)\".",
	"graphql": "A GraphQL endpoint. Subject: its URL; Value: introspection enabled, introspection disabled, or schema from --graphql-schema. " +
		"Data: points (injection points built from the schema).",
	"grpc": "A gRPC server (http.grpc). Subject: its URL (and path prefix); Value: grpc (native, HTTP/2) or grpc-web. Items: the " +
		"services reflection listed. Data: transport (TLS, or cleartext h2c), reflection (v1, v1alpha, or off), schema (reflection or " +
		"--grpc-proto), methods, read_only, write, destructive, streaming, captured (the app's own calls seen), health_services " +
		"(Health/List's), points (injection points made), not_called (methods never called).",
	"jsonrpc": "A JSON-RPC endpoint (http.jsonrpc). Subject: its URL; Value: 2.0 or 1.0. Items: the methods known. Data: product " +
		"(Ethereum client, aria2, Kodi, Bitcoin Core, and its version), discovery (rpc.discover, openrpc.json, system.listMethods), " +
		"methods, read_only, write, destructive, captured (the site's own calls seen), points, not_called.",
	"tls.client-auth": "How an HTTPS target treats TLS client certificates (tls.client-cert), when it asks for one. Subject: host:port; " +
		"Value: required or optional. Items: the certificate authorities it names. Data: acceptable_cas, without_certificate, " +
		"untrusted_certificate (a self-signed one yawast made), scan_certificate (--client-cert's): each the status, or how it was refused.",
	"mcp": "A Model Context Protocol server (http.mcp). Subject: its URL (the event stream for HTTP+SSE); Value: its transport " +
		"(streamable-http-stateless, streamable-http, http+sse) and protocol version, or \"requires credentials\". Items: its tools. " +
		"Data: server (name and version), auth (none or required), tools, read_only, write, destructive (by what calling them may do), " +
		"prompts, resources, templates, points (injection points made), not_called (tools never called), also_at.",
	"proxy": "What recon.proxy found of a reverse proxy in front of the target. Subject: the site; Value: \"reverse proxy\", " +
		"\"one server seen\", or \"not determined\"; Items: the evidence. Data: front (what rejected malformed requests), " +
		"origin (what answered a missing page).",
	"http2": "Whether the target speaks HTTP/2 (http.http2). Subject: host:port; Value: \"offered (ALPN)\", \"accepted, not offered\" " +
		"(HTTP/2's preface answered over TLS without ALPN), \"h2c (prior knowledge)\" (over plain HTTP), or \"not supported\". " +
		"Data: scheme, alpn (the protocol the server chose when offered h2 and http/1.1).",
	"websocket": "A WebSocket the site offers (http.websocket). Subject: its URL; Value: \"checks the origin\", or \"accepts \" " +
		"and the broadest foreign origin it accepted. Data: framework, found (where it was found), protocol (the subprotocol chosen).",
	"wsdl": "A WSDL document. Subject: its URL (or the --wsdl file); Value: the service's name. Data: namespace, " +
		"endpoints, operations, points (injection points made), and skipped (operations not tested, by reason).",
	"openapi": "An OpenAPI or Swagger document. Subject: its URL (or the --openapi file); Value: the API's title. Data: version, base " +
		"(the server URL), operations, tested (operations turned into requests), points, skipped (by reason).",
	"robots.txt": "robots.txt rules. Subject: its URL; Items: Allow and Disallow paths. Data: sitemaps.",
	"dns.address": "An address the target's host name resolves to. Subject: the host; Value: the address. " +
		"Data: ptr (reverse DNS), asn, as_name, country (from iptoasn.com data), private.",
	"dns.record": "DNS records of one type for a name (TXT, MX, NS, CNAME, CAA, DNSKEY, SRV). Subject: the name; " +
		"Value: the type; Items: the records (for MX, NS, and SRV, with the server's address and network).",
	"dns.subdomain": "A subdomain found by enumeration. Subject: the name; Items: its addresses. Data: cname, " +
		"asn, as_name.",
	"tls.connection": "A TLS handshake with the target. Subject: host:port; Value: the protocol version. Data: " +
		"cipher, alpn, ocsp_stapled, tls_scts, trusted, and without_sni (the certificate served when no SNI is sent).",
	"tls.certificate": "A certificate the server presented (or that was fetched to complete its chain). Subject: its " +
		"SHA-256 fingerprint; Value: its role (leaf, intermediate, root, fetched). Data: subject, issuer, sans, " +
		"serial, not_before, not_after, key, signature, wildcard, self_signed.",
	"tls.revocation": "The leaf certificate's revocation status. Subject: its fingerprint; Value: good, revoked, or " +
		"unknown. Data: method (stapled OCSP, CRL, or OCSP), revoked_at, reason.",
	"tls.protocol": "A supported protocol version. Subject: host:port; Value: the version; Items: its cipher " +
		"suites (IANA names), in the server's order when it enforces one. Data: server_order.",
	"tls.groups": "Key exchange groups the server accepts. Subject: host:port; Value: \"TLS 1.3\" or \"TLS 1.2 and " +
		"earlier\"; Items: the groups, in the server's preference order.",
	"tls.dh": "The server's DHE parameters. Subject: host:port; Value: the prime's size in bits. Data: group (when " +
		"it is a published prime), reused.",
	"tls.features": "Protocol features. Subject: host:port; Value: the forms of session resumption the server " +
		"supports. Data (each present when checked): tested_version, compression, secure_renegotiation, " +
		"client_renegotiation, extended_master_secret, fallback_scsv, heartbeat, npn, session_id_resumption, " +
		"session_tickets, ticket_resumption, ticket_lifetime_hint, tls13_tickets, tls13_resumption, " +
		"tls13_ticket_lifetime, max_early_data, early_data.",
	"tls.alpn": "Application protocols (ALPN) the server accepts, of h2, http/1.1, and http/1.0 offered one at a " +
		"time. Subject: host:port; Value: the protocols, or \"none\"; Items: the protocols.",
	"tls.dane": "The service's DANE TLSA records. Subject: _port._tcp.host; Value: how many match the served " +
		"chain; Items: the records. Data: dnssec_signed.",
	"mail.mta-sts": "The mail domain's MTA-STS policy. Subject: the domain; Value: its mode (enforce, testing, " +
		"none) or \"invalid\"; Items: its mx patterns. Data: id, max_age, or reason when invalid.",
	"mail.tls-rpt": "The mail domain's TLS-RPT report addresses. Subject: the domain; Value and Items: the addresses.",
	"mail.dane": "DANE TLSA records for an MX host (port 25). Subject: the MX host; Value: signed, unsigned, or " +
		"none; Items: the records.",
	"http.csp": "A distinct Content-Security-Policy, on the first page that sends it (nonces aside). Subject: the " +
		"page; Value: its protection against script injection (strict, allowlist, weak, no script restriction, " +
		"or report-only); Items: the policies (header, meta, or report-only). Data: pages.",
	"crawl.render": "Client-rendered pages. Value \"client-rendered\": a page is an application shell (Subject: the " +
		"page; Items: why). Value \"rendered N pages\": what rendering found (Subject: the target; Data: rendered, " +
		"forms, points, api_requests, scripted_logins).",
	"api.requests": "Requests the site's scripts made while rendered in a browser (XHR, fetch). Subject: the target; " +
		"Items: method, URL, and content type.",
	"api.script-calls": "API calls the site's scripts make, read from their code (each call's method and path, with {p} for a value " +
		"the code fills in at run time). Subject: the target; Value: how many, and how many were fetched; Items: method and path, " +
		"with the status of those fetched (GETs only); Data: scripts, calls, probed, fetched.",
	"auth.oauth": "The OAuth 2.0 or OpenID Connect flows the site uses: the authorization endpoints, client IDs, and redirect URIs " +
		"seen in its pages and sign-in redirects, and the providers' metadata documents.",
	"auth.registered": "The scan registered accounts of its own on the site (the auth section's register), which remain there. " +
		"Subject: the target; Value: how many; Items: each account's name and address.",
	"auth.session": "The scan signed in as its account. Subject: the sign-in page (the target, for credentials sent as " +
		"they are); Value: \"signed in\". Data: account, method (form, script, magic-link, passkey, basic, digest, ntlm, " +
		"oauth2, command, static), user, cookies (the session cookie names), authorization (the token scheme, when one is " +
		"sent), scripted (whether the page's script submitted the credentials), second_factor (totp or email code, when " +
		"one was entered), client (an OAuth2 client ID).",
	"target.redirect": "How the scan target was resolved from the URL given. Subject: the URL given; Value: the URL " +
		"scanned; Items: the redirects followed (from http to https, between www and the bare domain). Data: " +
		"https_fallback (the http:// URL did not answer), offsite_not_followed (a redirect to another site).",
	"mail.mx": "An MX host of the mail domain. Subject: the host; Value: its preference; Items: its addresses; Data: " +
		"provider (a hosted mail service), cname. With no MX hosts, Subject is the domain and Value \"none\" or \"null MX\".",
	"mail.spf": "The mail domain's SPF policy. Subject: the domain; Value: the record, or \"none\". Data: lookups and " +
		"void_lookups (counted across includes, as receivers do), all (the final qualifier), includes.",
	"mail.dmarc": "The DMARC policy that applies to the mail domain. Subject: the domain; Value: none, quarantine, reject, " +
		"or invalid (\"none\" also when there is no record). Data: record, record_at, pct, rua, ruf, sp, adkim, aspf.",
	"mail.dkim": "A DKIM key found at a common selector (or one given). Subject: selector._domainkey.domain; Value: the key " +
		"type and size, \"revoked\", or \"invalid\". Data: selector, testing, hashes. When none is found, Subject is the " +
		"domain, Value \"none found\", and Items the selectors tried.",
	"mail.smtp": "A mail server's SMTP service. Subject: host:port; Value: its greeting; Items: the EHLO extensions " +
		"offered before STARTTLS. Data: software (recognized from the greeting), starttls (ok, failed, or not offered), " +
		"tls (the version and cipher suite negotiated), auth_after_tls.",
	"mail.client": "A mail client endpoint of the mail domain (submission, IMAP, POP3). Subject: host:port; Value: the " +
		"protocol; Items: capabilities offered before TLS. Data: source (srv, autoconfig, or guessed), tls (implicit, " +
		"starttls, or none), version, certificate (valid, or its problems), provider (when run by a hosted provider, and " +
		"not checked), error.",
	"mail.bimi": "The mail domain's BIMI record. Subject: default._bimi.<domain>; Value: the logo URL. Data: record, " +
		"logo, certificate (the Verified Mark Certificate URL).",
	"stack": "The technology stack the scan identified. Subject: the target; Value: a summary, such as \"nginx, " +
		"unix, php, wordpress (behind cloudflare)\"; Items: each value's evidence. Data: per dimension (edge, " +
		"server, os, language, framework, database), the values with their confidence; versions, the product versions " +
		"the target showed (only one per product is used to rule checks out).",
	"tls.clients": "What real clients would negotiate with the server, simulated from its enumeration: one item per " +
		"client (\"Chrome 143: TLS 1.3, TLS_AES_128_GCM_SHA256, X25519MLKEM768\", or why it can't connect). Subject: " +
		"host:port. Data: the same, by client ID.",
	"tls.trust": "Which root programs trust the certificate's chain: Mozilla's, Apple's, Google Chrome's, and " +
		"Microsoft's root stores (from the CCADB). Subject: the certificate's SHA-256. Value: the programs that trust " +
		"it. Data: each program's verdict.",
	"tls.ech": "Encrypted Client Hello with the configuration the host's HTTPS record publishes: accepted, or not " +
		"used. Subject: the host.",
	"tls.remediation": "The smallest hardened TLS configuration, in steps (items), each simulated against real clients: " +
		"what it fixes, which clients would lose access, and which get a better connection; with the configuration for " +
		"the server software that terminates TLS, when known.",
	"tls.calendar": "What will change for the certificate, and when (items, by date): its expiry, CA certificates that " +
		"expire before it, the CA/Browser Forum's shrinking certificate lifetimes against its own, Chrome's P-256 distrust, " +
		"and distrust dates set for its root.",
	"tls.ticket-key": "The name of the key the server's session tickets are encrypted with (hex), as two tickets in a " +
		"row show it, with the server's other addresses that share it; \"varies\" when tickets don't show one.",
	"http.origins": "The HTTPS hosts the application uses (items), from its pages, scripts, forms, and browser requests, " +
		"each first or third party; --tls-hosts all checks the first-party hosts' TLS.",
	"tls.ct": "The host's unexpired certificates in Certificate Transparency logs (--ct-watch, via Cert Spotter), counted " +
		"by issuer (items), with the other names they cover: an inventory of the domain's certificates.",
	"tls.grade": "The configuration's grade by Qualys SSL Labs' SSL Server Rating Guide (2009r): A+ to F, T " +
		"(not trusted), or M (name mismatch). Subject: host:port. Data: guide, score (0-100), the protocol, key, " +
		"and cipher category scores, capped_by (the rules that lowered the grade, each with its cap), and warnings " +
		"(what keeps an A from A+).",
	"tls.profile": "The strictest of Mozilla's server-side TLS profiles the configuration meets: modern, " +
		"intermediate, or none. Subject: host:port. Data: guidelines (version), and for each stricter profile " +
		"(not_modern, not_intermediate) what keeps the configuration from meeting it.",
	"sitemap": "A sitemap. Subject: its URL. Data: source, format, page_urls, in_scope, child_sitemaps, compressed, truncated.",
}

// ObservationKey identifies an observation for de-duplication.
func (o Observation) ObservationKey() string {
	return o.Kind + "\x00" + o.Subject + "\x00" + o.Value
}
