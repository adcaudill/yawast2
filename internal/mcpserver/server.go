// Package mcpserver is yawast's MCP server (yawast mcp). Its tools are
// generic: they list what the registry and catalog hold (checks, rules,
// options) and run scans through the same layer as the command line
// (internal/scan), so new checks, rules, observation kinds, and options
// reach agents with no change here.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/internal/scan"
	"github.com/adcaudill/yawast2/internal/version"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Config configures the server; yawast mcp's command line sets it.
type Config struct {
	// Defaults are option values for every scan (operator options, and
	// defaults for agent options).
	Defaults scan.Values
	Policy   scan.Policy
	// MaxScans is how many scans may run at once.
	MaxScans int
	// Accounts are the accounts agents may sign in as, by name (yawast
	// mcp --config's auth section). Agents never see their credentials,
	// and may use one only on a target its hosts list.
	Accounts *auth.Config
}

// Server is the MCP server with its running scans.
type Server struct {
	*mcp.Server
	m       *manager
	catalog *rules.Catalog
	cfg     Config
}

const instructions = `yawast is a web application and TLS security scanner. Only scan systems you are authorized to test.

Workflow: find check IDs with list_checks (or rule IDs with list_rules), then scan with a narrow selection.
A scan returns its results when it finishes within wait_seconds; otherwise call get_scan with its scan_id.
Findings are problems; observations are facts (technologies, TLS certificates and protocols, DNS records).

Targeted questions:
- Is parameter id of https://x/item.php?id=1 injectable (SQL)? scan {target: "https://x/item.php?id=1",
  checks: ["inject.sqli"], options: {param: ["id"]}}. The target's own parameters are tested, without a crawl.
- A POST or JSON request: add options {data: "user=a&pass=b"} (or a JSON body) and level "intrusive"
  (non-idempotent requests are only tested at that level). Other methods: options {method: "PUT"}.
- What algorithms does a server's certificate chain use? scan {mode: "tls", target: "host:443",
  checks: ["tls.certificate"]}; each tls.certificate observation has data.key and data.signature.
  Mail and other services: options {starttls: "smtp"}.
- DNS: scan {mode: "dns", target: "example.com"}.
- An SSH server (its software and version, known CVEs, algorithms, host keys, authentication methods offered,
  Terrapin, SSHFP records): scan {mode: "ssh", target: "host" or "host:2222"}.
- Mail security (MX, SPF, DMARC, DKIM, MTA-STS, DANE, and each MX host's SMTP and TLS): scan {mode: "mail",
  target: "example.com"}; options {dkim-selector: ["s2024"]} adds DKIM selectors to look for. Results for MX
  hosts name the host in the finding URL (smtp://host:25) and in checks[].target.

Signed-in scans: when list_accounts is offered, scan {accounts: ["name"]} signs in as that account first; a
second name is tried on the first's pages (one account reaching another's). Accounts work only on the hosts
they list, and their credentials are never shown.

Levels: passive (no requests beyond fetching pages), safe (default), intrusive (time-based payloads,
non-idempotent requests). list_options describes the options; some are fixed by whoever runs this server.`

// New returns a server. Scans run under ctx, and are cancelled when it ends.
func New(ctx context.Context, cfg Config) (*Server, error) {
	cat, err := rules.Default()
	if err != nil {
		return nil, err
	}
	if cfg.MaxScans < 1 {
		cfg.MaxScans = 1
	}
	s := &Server{
		Server: mcp.NewServer(&mcp.Implementation{Name: "yawast", Version: version.String()},
			&mcp.ServerOptions{Instructions: instructions}),
		m:       &manager{base: ctx, defaults: cfg.Defaults, policy: cfg.Policy, maxRun: cfg.MaxScans, runs: map[string]*run{}},
		catalog: cat,
		cfg:     cfg,
	}
	go func() { <-ctx.Done(); s.m.cancelAll() }()
	if err := s.addTools(); err != nil {
		return nil, err
	}
	return s, nil
}

// Run serves on the transport until the client disconnects or ctx ends.
func (s *Server) Run(ctx context.Context, t mcp.Transport) error { return s.Server.Run(ctx, t) }

func readOnly(title string) *mcp.ToolAnnotations {
	f := false
	return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, OpenWorldHint: &f}
}

func (s *Server) addTools() error {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "list_checks", Annotations: readOnly("List checks"),
		Description: "Lists yawast's checks: ID, what it tests, phase, intrusiveness level, tags, whether it is opt-in, the " +
			"rules (finding types) it can report, and the observation kinds it records. Filter by mode, tag, or text."},
		s.listChecks)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "list_rules", Annotations: readOnly("List rules"),
		Description: "Lists the rules: the kinds of findings yawast reports, with ID, name, and severity. Filter by text or check ID."},
		s.listRules)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "explain_rule", Annotations: readOnly("Explain a rule"),
		Description: "Describes a rule: what the finding means, its severity, remediation, CWE, and references."},
		s.explainRule)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "list_options", Annotations: readOnly("List scan options"),
		Description: "Lists the options the scan tool accepts in its options object, for a mode: type, default, " +
			"description, and whether it can be set per scan (others are fixed by whoever runs this server)."},
		s.listOptions)

	schema, err := scanSchema(s.cfg.Accounts)
	if err != nil {
		return err
	}
	if !s.cfg.Accounts.Empty() {
		mcp.AddTool(s.Server, &mcp.Tool{Name: "list_accounts", Annotations: readOnly("List accounts"),
			Description: "Lists the accounts scans can sign in as (the scan tool's accounts): each one's name, how it signs " +
				"in, its user name, the hosts it may be used on, and what it sends (never the credentials themselves)."},
			s.listAccounts)
	}
	t, f := true, false
	mcp.AddTool(s.Server, &mcp.Tool{Name: "scan", InputSchema: schema,
		Annotations: &mcp.ToolAnnotations{Title: "Scan", DestructiveHint: &f, OpenWorldHint: &t},
		Description: "Scans a website (mode web: a URL), a TLS service (mode tls: host:port), or a domain's DNS (mode dns). " +
			"Select checks by ID pattern (checks) or tag to answer a specific question quickly; with none, every default " +
			"check runs (minutes to hours). The target URL's parameters, and a body given in options.data, are tested " +
			"directly; options.param limits testing to named parameters. Waits up to wait_seconds for the results, then " +
			"returns the scan_id to poll with get_scan. Sends real attack payloads: only scan systems you are authorized to test."},
		s.scan)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "get_scan", Annotations: readOnly("Get a scan"),
		Description: "Returns a scan's status and, when finished, its results (most severe findings first, observations, " +
			"and checks that failed, were skipped, or noted limits). Waits up to wait_seconds for a running scan."},
		s.getScan)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "get_results", Annotations: readOnly("Get scan results"),
		Description: "Pages through a finished scan's findings and observations, filtered by severity, rule, check, or " +
			"observation kind."},
		s.getResults)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "get_finding", Annotations: readOnly("Get a finding"),
		Description: "Returns one finding with its evidence (the HTTP request and response) and its rule's description and remediation."},
		s.getFinding)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "list_scans", Annotations: readOnly("List scans"),
		Description: "Lists this server's scans, newest first, with their status."},
		s.listScans)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "cancel_scan",
		Annotations: &mcp.ToolAnnotations{Title: "Cancel a scan", DestructiveHint: &f, IdempotentHint: true, OpenWorldHint: &f},
		Description: "Stops a running scan. Results found so far are kept (the scan is marked incomplete)."},
		s.cancelScan)
	return nil
}

// CheckInfo describes a check.
type CheckInfo struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Phase       string   `json:"phase"`
	Level       string   `json:"level" jsonschema:"the --level the check needs: passive, safe, or intrusive"`
	Modes       []string `json:"modes" jsonschema:"the scan modes it runs in"`
	Tags        []string `json:"tags,omitempty"`
	OptIn       bool     `json:"opt_in,omitempty" jsonschema:"off by default: runs only when selected by exact ID in checks, or in enable"`
	Requires    []string `json:"requires,omitempty" jsonschema:"technologies it needs; skipped as not applicable when the identified stack rules them out"`
	Rules       []string `json:"rules,omitempty"`
	Observes    []string `json:"observes,omitempty"`
}

type listChecksIn struct {
	Mode  string `json:"mode,omitempty" jsonschema:"only checks that run in this mode: web, tls, dns, or mail"`
	Tag   string `json:"tag,omitempty" jsonschema:"only checks with this tag"`
	Query string `json:"query,omitempty" jsonschema:"only checks whose ID, name, or description contains this text"`
}

type listChecksOut struct {
	Checks []CheckInfo `json:"checks"`
}

func checkModes(m engine.Meta) []string {
	var modes []string
	for _, mode := range scan.Modes {
		if scan.Runs(mode, m) {
			modes = append(modes, string(mode))
		}
	}
	return modes
}

func (s *Server) listChecks(_ context.Context, _ *mcp.CallToolRequest, in listChecksIn) (*mcp.CallToolResult, listChecksOut, error) {
	out := listChecksOut{Checks: []CheckInfo{}}
	q := strings.ToLower(in.Query)
	for _, c := range engine.Registered() {
		m := c.Meta()
		modes := checkModes(m)
		if in.Mode != "" && !slices.Contains(modes, in.Mode) {
			continue
		}
		if in.Tag != "" && !slices.Contains(m.Tags, in.Tag) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(m.ID+" "+m.Name+" "+m.Description), q) {
			continue
		}
		var requires []string
		for _, r := range m.Requires {
			requires = append(requires, r.Dimension+":"+strings.Join(r.Names, "|"))
		}
		out.Checks = append(out.Checks, CheckInfo{
			ID: m.ID, Name: m.Name, Description: m.Description, Phase: m.Phase.String(), Level: m.Intrusiveness.String(),
			Modes: modes, Tags: m.Tags, OptIn: m.OptIn, Requires: requires, Rules: m.Rules, Observes: m.Observes,
		})
	}
	return nil, out, nil
}

// RuleInfo is a rule, briefly.
type RuleInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
}

type listRulesIn struct {
	Query string `json:"query,omitempty" jsonschema:"only rules whose ID or name contains this text"`
	Check string `json:"check,omitempty" jsonschema:"only rules this check can report"`
}

type listRulesOut struct {
	Rules []RuleInfo `json:"rules"`
}

func (s *Server) listRules(_ context.Context, _ *mcp.CallToolRequest, in listRulesIn) (*mcp.CallToolResult, listRulesOut, error) {
	var allowed []string
	if in.Check != "" {
		found := false
		for _, c := range engine.Registered() {
			if c.Meta().ID == in.Check {
				allowed, found = c.Meta().Rules, true
			}
		}
		if !found {
			return nil, listRulesOut{}, fmt.Errorf("no check %q (see list_checks)", in.Check)
		}
	}
	out := listRulesOut{Rules: []RuleInfo{}}
	q := strings.ToLower(in.Query)
	for _, r := range s.catalog.All() {
		if in.Check != "" && !slices.Contains(allowed, r.ID) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(r.ID+" "+r.Name), q) {
			continue
		}
		out.Rules = append(out.Rules, RuleInfo{ID: r.ID, Name: r.Name, Severity: r.Severity.String()})
	}
	return nil, out, nil
}

type explainRuleIn struct {
	ID string `json:"id" jsonschema:"the rule ID, such as inject.sqli.error"`
}

// RuleDetail is a rule in full.
type RuleDetail struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation,omitempty"`
	CWE         []int    `json:"cwe,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	References  []string `json:"references,omitempty"`
	Checks      []string `json:"checks" jsonschema:"the checks that report it"`
}

func (s *Server) explainRule(_ context.Context, _ *mcp.CallToolRequest, in explainRuleIn) (*mcp.CallToolResult, RuleDetail, error) {
	r, ok := s.catalog.Get(in.ID)
	if !ok {
		return nil, RuleDetail{}, fmt.Errorf("no rule %q (see list_rules)", in.ID)
	}
	d := RuleDetail{ID: r.ID, Name: r.Name, Severity: r.Severity.String(), Description: r.Description,
		Remediation: r.Remediation, CWE: r.CWE, Tags: r.Tags, Checks: []string{}}
	for _, ref := range r.References {
		d.References = append(d.References, ref.URL)
	}
	for _, c := range engine.Registered() {
		if slices.Contains(c.Meta().Rules, r.ID) {
			d.Checks = append(d.Checks, c.Meta().ID)
		}
	}
	return nil, d, nil
}

// OptionInfo describes a scan option.
type OptionInfo struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Default     string   `json:"default,omitempty"`
	Description string   `json:"description"`
	Enum        []string `json:"enum,omitempty"`
	Modes       []string `json:"modes"`
	Settable    bool     `json:"settable" jsonschema:"whether a scan can set it; otherwise it is fixed by whoever runs this server"`
	ServerValue string   `json:"server_value,omitempty" jsonschema:"the value this server sets for every scan"`
}

type listOptionsIn struct {
	Mode string `json:"mode,omitempty" jsonschema:"only options for this mode: web, tls, dns, or mail"`
}

type listOptionsOut struct {
	Options []OptionInfo `json:"options"`
}

func (s *Server) listOptions(_ context.Context, _ *mcp.CallToolRequest, in listOptionsIn) (*mcp.CallToolResult, listOptionsOut, error) {
	out := listOptionsOut{Options: []OptionInfo{}}
	for _, o := range scan.Options {
		if o.Access == scan.CLIOnly || (in.Mode != "" && !o.In(scan.Mode(in.Mode))) {
			continue
		}
		info := OptionInfo{Name: o.Name, Type: kindName(o.Kind), Default: formatValue(o.Default),
			Description: o.Usage, Enum: o.Enum, Settable: o.Access == scan.Agent}
		for _, m := range scan.Modes {
			if o.In(m) {
				info.Modes = append(info.Modes, string(m))
			}
		}
		if v, ok := s.cfg.Defaults[o.Name]; ok {
			info.ServerValue = formatValue(v)
		}
		out.Options = append(out.Options, info)
	}
	return nil, out, nil
}

func kindName(k scan.Kind) string {
	switch k {
	case scan.Strings:
		return "array of strings"
	case scan.Int:
		return "integer"
	case scan.Float:
		return "number"
	case scan.Duration:
		return "duration (such as \"30s\" or \"5m\")"
	case scan.Bool:
		return "boolean"
	}
	return "string"
}

func formatValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case []string:
		return strings.Join(x, ", ")
	case time.Duration:
		if x == 0 {
			return "0 (none)"
		}
		return x.String()
	case string:
		return x
	}
	return fmt.Sprint(v)
}

// scanIn is the scan tool's input. Options' schema is generated from
// scan.Options (see scanSchema).
type scanIn struct {
	Target      string         `json:"target" jsonschema:"a URL (web), host:port (tls), or domain (dns, mail)"`
	Mode        string         `json:"mode,omitempty" jsonschema:"web (default), tls, dns, or mail"`
	Checks      []string       `json:"checks,omitempty" jsonschema:"check ID patterns to run, such as inject.sqli or tls.*; default all"`
	Tags        []string       `json:"tags,omitempty" jsonschema:"only checks with one of these tags"`
	Exclude     []string       `json:"exclude,omitempty" jsonschema:"check ID patterns to skip"`
	Enable      []string       `json:"enable,omitempty" jsonschema:"opt-in check ID patterns to run as well"`
	Level       string         `json:"level,omitempty" jsonschema:"maximum intrusiveness: passive, safe (default), or intrusive"`
	Options     map[string]any `json:"options,omitempty"`
	Accounts    []string       `json:"accounts,omitempty"`
	WaitSeconds *int           `json:"wait_seconds,omitempty" jsonschema:"how long to wait for the results before returning the scan_id (default 60, at most 300; 0 returns at once)"`
}

// scanSchema infers scanIn's schema and fills in options from the table.
func scanSchema(accounts *auth.Config) (*jsonschema.Schema, error) {
	s, err := jsonschema.For[scanIn](nil)
	if err != nil {
		return nil, err
	}
	if accounts.Empty() {
		delete(s.Properties, "accounts")
	} else {
		items := &jsonschema.Schema{Type: "string"}
		for _, n := range accounts.Names() {
			items.Enum = append(items.Enum, n)
		}
		s.Properties["accounts"] = &jsonschema.Schema{Type: "array", Items: items,
			Description: "sign in as these accounts (see list_accounts), web mode only: the first is the scan's own, so it " +
				"covers what that account can reach; a second is tried on the first's pages (access control). " +
				"Default: none, an unauthenticated scan"}
	}
	for _, m := range scan.Modes {
		s.Properties["mode"].Enum = append(s.Properties["mode"].Enum, string(m))
	}
	s.Properties["level"].Enum = []any{"passive", "safe", "intrusive"}
	opts := &jsonschema.Schema{Type: "object", Properties: map[string]*jsonschema.Schema{},
		// Other properties are rejected by scan.FromJSON, which says why (an
		// option fixed by whoever runs the server, or one for another mode).
		Description: "scan options (see list_options); options fixed by whoever runs this server are not accepted"}
	for _, o := range scan.Options {
		if o.Access != scan.Agent {
			continue
		}
		p := &jsonschema.Schema{Description: o.Usage}
		switch o.Kind {
		case scan.String:
			p.Type = "string"
			for _, e := range o.Enum {
				p.Enum = append(p.Enum, e)
			}
		case scan.Strings:
			p.Type, p.Items = "array", &jsonschema.Schema{Type: "string"}
		case scan.Int:
			p.Type = "integer"
		case scan.Float:
			p.Type = "number"
		case scan.Duration:
			p.Type = "string"
			p.Description += ` (a duration, such as "30s" or "5m")`
		case scan.Bool:
			p.Type = "boolean"
		}
		if len(o.Modes) > 0 {
			var modes []string
			for _, m := range o.Modes {
				modes = append(modes, string(m))
			}
			p.Description += " [" + strings.Join(modes, ", ") + " mode]"
		}
		opts.Properties[o.Name] = p
	}
	s.Properties["options"] = opts
	return s, nil
}

const (
	defaultWait = 60 * time.Second
	maxWait     = 300 * time.Second
)

func waitFor(secs *int) time.Duration {
	if secs == nil {
		return defaultWait
	}
	d := time.Duration(*secs) * time.Second
	return min(max(d, 0), maxWait)
}

func (s *Server) scan(ctx context.Context, req *mcp.CallToolRequest, in scanIn) (*mcp.CallToolResult, ScanOut, error) {
	mode := scan.Mode(in.Mode)
	if mode == "" {
		mode = scan.Web
	}
	if !slices.Contains(scan.Modes, mode) {
		return nil, ScanOut{}, fmt.Errorf("unknown mode %q (see the scan tool's mode values)", in.Mode)
	}
	opts, err := scan.FromJSON(in.Options, mode)
	if err != nil {
		return nil, ScanOut{}, err
	}
	accounts, err := s.accountsFor(in.Accounts, mode, in.Target)
	if err != nil {
		return nil, ScanOut{}, err
	}
	r, err := s.m.start(scan.Request{
		Mode: mode, Target: in.Target, Checks: in.Checks, Tags: in.Tags, Exclude: in.Exclude, Enable: in.Enable,
		Level: in.Level, Options: opts, Auth: accounts,
	})
	if err != nil {
		return nil, ScanOut{}, err
	}
	s.waitAndReport(ctx, req, r, waitFor(in.WaitSeconds))
	return nil, describe(r), nil
}

// waitAndReport waits for the scan, sending progress notifications when
// the client asked for them.
func (s *Server) waitAndReport(ctx context.Context, req *mcp.CallToolRequest, r *run, d time.Duration) {
	var token any
	if req != nil && req.Params != nil {
		token = req.Params.GetProgressToken()
	}
	last := -1
	r.wait(ctx, d, func() {
		if token == nil || req.Session == nil {
			return
		}
		_, done, total, findings, _, _ := r.snapshot()
		if done == last {
			return
		}
		last = done
		_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: token,
			Progress: float64(done), Total: float64(total),
			Message: fmt.Sprintf("%d of %d checks done, %d findings", done, total, findings)})
	})
}

type scanIDIn struct {
	ScanID      string `json:"scan_id"`
	WaitSeconds *int   `json:"wait_seconds,omitempty" jsonschema:"how long to wait for a running scan to finish (default 60, at most 300; 0 returns at once)"`
}

func (s *Server) getScan(ctx context.Context, req *mcp.CallToolRequest, in scanIDIn) (*mcp.CallToolResult, ScanOut, error) {
	r, err := s.m.get(in.ScanID)
	if err != nil {
		return nil, ScanOut{}, err
	}
	s.waitAndReport(ctx, req, r, waitFor(in.WaitSeconds))
	return nil, describe(r), nil
}

type getResultsIn struct {
	ScanID           string   `json:"scan_id"`
	MinSeverity      string   `json:"min_severity,omitempty" jsonschema:"info, low, medium, high, or critical"`
	Rules            []string `json:"rules,omitempty" jsonschema:"only findings of these rule IDs"`
	Checks           []string `json:"checks,omitempty" jsonschema:"only findings and observations from these check IDs"`
	ObservationKinds []string `json:"observation_kinds,omitempty" jsonschema:"only observations of these kinds, such as tls.certificate or technology; default all"`
	NoObservations   bool     `json:"no_observations,omitempty" jsonschema:"return findings only"`
	NoFindings       bool     `json:"no_findings,omitempty" jsonschema:"return observations only"`
	Offset           int      `json:"offset,omitempty" jsonschema:"skip this many findings and observations (for paging)"`
	Limit            int      `json:"limit,omitempty" jsonschema:"at most this many findings, and this many observations (default 100)"`
}

type getResultsOut struct {
	Status            string           `json:"status"`
	Findings          []FindingOut     `json:"findings"`
	FindingsTotal     int              `json:"findings_total"`
	Observations      []ObservationOut `json:"observations"`
	ObservationsTotal int              `json:"observations_total"`
}

func (s *Server) getResults(_ context.Context, _ *mcp.CallToolRequest, in getResultsIn) (*mcp.CallToolResult, getResultsOut, error) {
	r, err := s.m.get(in.ScanID)
	if err != nil {
		return nil, getResultsOut{}, err
	}
	status, _, _, _, rep, _ := r.snapshot()
	out := getResultsOut{Status: status, Findings: []FindingOut{}, Observations: []ObservationOut{}}
	if rep == nil {
		return nil, out, fmt.Errorf("scan %s is %s: results are available when it finishes (get_scan waits for it)", r.id, status)
	}
	var minSev finding.Severity
	if in.MinSeverity != "" {
		if minSev, err = finding.ParseSeverity(in.MinSeverity); err != nil {
			return nil, out, err
		}
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 100
	}
	page := func(n int) (int, int) {
		lo := min(max(in.Offset, 0), n)
		return lo, min(lo+limit, n)
	}
	if !in.NoFindings {
		var fs []finding.Finding
		for _, f := range sortFindings(rep.Findings) {
			if f.Severity < minSev || (len(in.Rules) > 0 && !slices.Contains(in.Rules, f.RuleID)) ||
				(len(in.Checks) > 0 && !slices.Contains(in.Checks, f.CheckID)) {
				continue
			}
			fs = append(fs, f)
		}
		out.FindingsTotal = len(fs)
		lo, hi := page(len(fs))
		for _, f := range fs[lo:hi] {
			out.Findings = append(out.Findings, findingOut(f))
		}
	}
	if !in.NoObservations {
		var os []finding.Observation
		for _, o := range rep.Observations {
			if (len(in.ObservationKinds) > 0 && !slices.Contains(in.ObservationKinds, o.Kind)) ||
				(len(in.Checks) > 0 && !slices.Contains(in.Checks, o.CheckID)) {
				continue
			}
			os = append(os, o)
		}
		out.ObservationsTotal = len(os)
		lo, hi := page(len(os))
		for _, o := range os[lo:hi] {
			out.Observations = append(out.Observations, observationOut(o))
		}
	}
	return nil, out, nil
}

type getFindingIn struct {
	ScanID      string `json:"scan_id"`
	Fingerprint string `json:"fingerprint"`
}

func (s *Server) getFinding(_ context.Context, _ *mcp.CallToolRequest, in getFindingIn) (*mcp.CallToolResult, FindingDetail, error) {
	r, err := s.m.get(in.ScanID)
	if err != nil {
		return nil, FindingDetail{}, err
	}
	_, _, _, _, rep, _ := r.snapshot()
	if rep == nil {
		return nil, FindingDetail{}, fmt.Errorf("scan %s has not finished", r.id)
	}
	for _, f := range rep.Findings {
		if f.Fingerprint == in.Fingerprint {
			return nil, findingDetail(f, s.catalog), nil
		}
	}
	return nil, FindingDetail{}, fmt.Errorf("no finding %q in scan %s", in.Fingerprint, r.id)
}

// ScanBrief is a scan in list_scans.
type ScanBrief struct {
	ScanID   string `json:"scan_id"`
	Status   string `json:"status"`
	Mode     string `json:"mode"`
	Target   string `json:"target"`
	Started  string `json:"started"`
	Findings int    `json:"findings"`
}

type listScansOut struct {
	Scans []ScanBrief `json:"scans"`
}

func (s *Server) listScans(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listScansOut, error) {
	out := listScansOut{Scans: []ScanBrief{}}
	for _, r := range s.m.list() {
		status, _, _, findings, _, _ := r.snapshot()
		out.Scans = append(out.Scans, ScanBrief{ScanID: r.id, Status: status, Mode: string(r.mode), Target: r.target,
			Started: r.started.UTC().Format(time.RFC3339), Findings: findings})
	}
	sort.SliceStable(out.Scans, func(i, j int) bool { return out.Scans[i].Started > out.Scans[j].Started })
	return nil, out, nil
}

func (s *Server) cancelScan(_ context.Context, _ *mcp.CallToolRequest, in scanIDIn) (*mcp.CallToolResult, ScanOut, error) {
	r, err := s.m.get(in.ScanID)
	if err != nil {
		return nil, ScanOut{}, err
	}
	r.mu.Lock()
	if r.status == statusRunning {
		r.cancelled = true
	}
	r.mu.Unlock()
	r.cancel()
	<-r.done
	return nil, describe(r), nil
}

// accountsFor returns the accounts an agent named for a scan of target,
// each of which must list the target's host.
func (s *Server) accountsFor(names []string, mode scan.Mode, target string) (*auth.Config, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if s.cfg.Accounts.Empty() {
		return nil, errors.New("this server offers no accounts to sign in as")
	}
	if mode != scan.Web {
		return nil, errors.New("accounts are for web scans")
	}
	picked, err := s.cfg.Accounts.Pick(names)
	if err != nil {
		return nil, err
	}
	u, err := scan.ParseTarget(mode, target, "")
	if err != nil {
		return nil, err
	}
	for _, a := range picked.Accounts {
		if !a.Lists(u.Hostname()) {
			return nil, fmt.Errorf("account %q may not be used on %s (its hosts: %s)", a.Name, u.Hostname(), strings.Join(a.Hosts, ", "))
		}
	}
	return picked, nil
}

type listAccountsOut struct {
	Accounts []auth.Summary `json:"accounts"`
}

func (s *Server) listAccounts(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, listAccountsOut, error) {
	out := listAccountsOut{Accounts: []auth.Summary{}}
	for _, a := range s.cfg.Accounts.Accounts {
		out.Accounts = append(out.Accounts, a.Summarize())
	}
	return nil, out, nil
}
