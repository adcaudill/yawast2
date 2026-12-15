// Package network holds checks of the target host's network services.
package network

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/wordlist"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Ports{}) }

const (
	// portTimeout is how long a connection may take before the port counts
	// as closed (yawast-ng: 0.75s).
	portTimeout = 750 * time.Millisecond
	portWorkers = 16
)

// Ports connects to the 999 most common TCP ports on each of the target
// host's addresses (yawast-ng's --ports), and the database ports that list
// lacks, and records the open ones. A
// connection is opened and closed; nothing is sent. Off by default: it is
// a port scan, which some networks alert on.
//
// Open ports of services that shouldn't face the internet are findings:
// cleartext administration and file transfer (telnet, FTP, rlogin, rsh),
// remote desktops (RDP, VNC), and databases. Where the service speaks first
// (FTP's greeting, telnet's option negotiation, VNC's version, MySQL's
// handshake), what it sends is read, still sending nothing, and confirms
// it (certain); otherwise the port's number names it (firm). A database
// port is then signed in to as anyone may: Redis and Memcached without a
// password, Elasticsearch's and CouchDB's HTTP APIs without credentials,
// MySQL as root with an empty password, PostgreSQL as postgres with none
// or "postgres"; only the server's version or status is read.
type Ports struct {
	List []wordlist.Port // nil: the embedded list
}

func (Ports) Meta() engine.Meta {
	return engine.Meta{
		ID:   "network.ports",
		Name: "Open ports",
		Description: "Connects to the 999 most common TCP ports on each of the host's addresses, records the " +
			"open ones, and reports cleartext administration, remote desktops, and databases among them, and databases " +
			"that take anyone (no password, or the default one) (a port scan; off by default).",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Intrusive,
		OptIn:         true,
		Tags:          []string{"network"},
		Observes:      []string{"network.port"},
		Rules:         []string{ruleCleartext, ruleRemoteAccess, ruleDatabase, ruleNoAuth},
	}
}

func (c Ports) Run(ctx context.Context, env *engine.Env) error {
	host := env.Target.Hostname()
	var addrs []string
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []string{ip.String()}
	} else {
		addrs, _ = env.HTTP.Addresses(ctx, host)
	}
	if len(addrs) == 0 {
		env.Note("the host didn't resolve; ports were not scanned")
		return nil
	}
	ports := c.List
	if ports == nil {
		ports = wordlist.Ports()
		// The services that shouldn't face the internet, those the common
		// list (nmap's, older than Redis and MongoDB) leaves out among them.
		have := map[int]bool{}
		for _, p := range ports {
			have[p.Number] = true
		}
		extra := make([]int, 0, len(exposedServices))
		for n := range exposedServices {
			if !have[n] {
				extra = append(extra, n)
			}
		}
		sort.Ints(extra)
		for _, n := range extra {
			ports = append(ports, wordlist.Port{Number: n, Name: strings.ToLower(exposedServices[n].name), Desc: exposedServices[n].name})
		}
	}
	type job struct {
		addr string
		port wordlist.Port
	}
	jobs := make(chan job)
	var mu sync.Mutex
	var open []job
	var wg sync.WaitGroup
	for range portWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				dctx, cancel := context.WithTimeout(ctx, portTimeout)
				c, err := env.HTTP.Dial(dctx, &url.URL{Scheme: "tcp", Host: net.JoinHostPort(j.addr, strconv.Itoa(j.port.Number))})
				cancel()
				if err != nil {
					continue
				}
				_ = c.Close()
				mu.Lock()
				open = append(open, j)
				mu.Unlock()
			}
		}()
	}
feed:
	for _, a := range addrs {
		for _, p := range ports {
			select {
			case <-ctx.Done():
				break feed
			case jobs <- job{a, p}:
			}
		}
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	sort.Slice(open, func(i, k int) bool {
		if open[i].addr != open[k].addr {
			return open[i].addr < open[k].addr
		}
		return open[i].port.Number < open[k].port.Number
	})
	for _, o := range open {
		env.Observe(finding.Observation{Kind: "network.port", Subject: net.JoinHostPort(o.addr, strconv.Itoa(o.port.Number)),
			Value: o.port.Name, Data: map[string]string{"service": o.port.Desc, "host": host}})
	}
	env.Note(fmt.Sprintf("connected to %d common TCP ports on %s; %d open", len(ports), strings.Join(addrs, ", "), len(open)))
	for _, o := range open {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		svc, ok := exposedServices[o.port.Number]
		if !ok {
			continue
		}
		hostPort := net.JoinHostPort(o.addr, strconv.Itoa(o.port.Number))
		conf, banner := finding.ConfidenceFirm, ""
		if svc.speaks != nil {
			if b := readBanner(ctx, env, hostPort); b != nil {
				if !svc.speaks(b) {
					continue // something else answers on the port
				}
				conf, banner = finding.ConfidenceCertain, bannerText(o.port.Number, b)
			}
		}
		data := map[string]string{"service": svc.name, "port": strconv.Itoa(o.port.Number), "address": o.addr, "host": host}
		how := "the port is open, and is " + svc.name + "'s"
		if banner != "" {
			data["banner"] = banner
			how = "the service on the port identified itself as " + svc.name
		}
		data["how"] = how
		env.Emit(finding.Finding{RuleID: svc.rule, Confidence: conf,
			Location: finding.Location{URL: "tcp://" + hostPort}, Key: svc.name,
			Evidence: finding.Evidence{Highlight: svc.name + " on " + hostPort, Data: data}})
		// Open to anyone: no password, or the default one (ASVS V13.2.3).
		if got := probeNoAuth(ctx, env, o.port.Number, hostPort); got != "" {
			env.Emit(finding.Finding{RuleID: ruleNoAuth, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: "tcp://" + hostPort}, Key: svc.name,
				Evidence: finding.Evidence{Highlight: got, Data: map[string]string{"service": svc.name, "port": strconv.Itoa(o.port.Number),
					"address": o.addr, "host": host, "how": got}}})
		}
	}
	return nil
}

const (
	ruleCleartext    = "network.service.cleartext"
	ruleRemoteAccess = "network.service.remote-access"
	ruleDatabase     = "network.service.database"
)

// exposedService is a service that shouldn't face the internet, and how
// to recognize what it sends first (nil: it waits for the client).
type exposedService struct {
	name, rule string
	speaks     func(first []byte) bool
}

func prefix(p string) func([]byte) bool {
	return func(b []byte) bool { return bytes.HasPrefix(b, []byte(p)) }
}

var exposedServices = map[int]exposedService{
	21: {"FTP", ruleCleartext, prefix("220")},
	// Telnet opens with option negotiation (IAC, 0xFF), or a login prompt.
	23: {"telnet", ruleCleartext, func(b []byte) bool {
		return b[0] == 0xff || bytes.Contains(bytes.ToLower(b), []byte("login"))
	}},
	512:  {"rexec", ruleCleartext, nil},
	513:  {"rlogin", ruleCleartext, nil},
	514:  {"rsh", ruleCleartext, nil},
	3389: {"Remote Desktop (RDP)", ruleRemoteAccess, nil},
	5900: {"VNC", ruleRemoteAccess, prefix("RFB ")},
	5901: {"VNC", ruleRemoteAccess, prefix("RFB ")},
	5902: {"VNC", ruleRemoteAccess, prefix("RFB ")},
	// MySQL and MariaDB greet with a handshake: a 3-byte length, sequence
	// 0, and protocol version 10.
	3306:  {"MySQL", ruleDatabase, func(b []byte) bool { return len(b) > 5 && b[3] == 0 && b[4] == 10 }},
	5432:  {"PostgreSQL", ruleDatabase, nil},
	1433:  {"SQL Server", ruleDatabase, nil},
	1521:  {"Oracle", ruleDatabase, nil},
	27017: {"MongoDB", ruleDatabase, nil},
	6379:  {"Redis", ruleDatabase, nil},
	9200:  {"Elasticsearch", ruleDatabase, nil},
	5984:  {"CouchDB", ruleDatabase, nil},
	9042:  {"Cassandra", ruleDatabase, nil},
	11211: {"Memcached", ruleDatabase, nil},
}

// readBanner returns what a service sends first, within a second and a
// half, sending nothing; nil when it sends nothing.
func readBanner(ctx context.Context, env *engine.Env, hostPort string) []byte {
	dctx, cancel := context.WithTimeout(ctx, portTimeout)
	defer cancel()
	c, err := env.HTTP.Dial(dctx, &url.URL{Scheme: "tcp", Host: hostPort})
	if err != nil {
		return nil
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 256)
	n, _ := c.Read(buf)
	if n == 0 {
		return nil
	}
	return buf[:n]
}

// bannerText is what evidence keeps of a banner: MySQL's server version
// (not the handshake's random salt), or the first line of the rest.
func bannerText(port int, b []byte) string {
	if port == 3306 && len(b) > 5 {
		if end := bytes.IndexByte(b[5:], 0); end > 0 {
			return "MySQL " + printable(b[5:5+end])
		}
	}
	line, _, _ := strings.Cut(printable(b), "  ")
	if len(line) > 120 {
		line = line[:120]
	}
	return line
}

// printable is a banner's printable text, for evidence.
func printable(b []byte) string {
	var out strings.Builder
	for _, c := range b {
		switch {
		case c >= 0x20 && c < 0x7f:
			out.WriteByte(c)
		case c == '\n' || c == '\r':
			out.WriteByte(' ')
		}
	}
	return strings.TrimSpace(out.String())
}
