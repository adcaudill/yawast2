// Package network holds checks of the target host's network services.
package network

import (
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
// host's addresses (yawast-ng's --ports) and records the open ones. A
// connection is opened and closed; nothing is sent. Off by default: it is
// a port scan, which some networks alert on.
type Ports struct {
	List []wordlist.Port // nil: the embedded list
}

func (Ports) Meta() engine.Meta {
	return engine.Meta{
		ID:   "network.ports",
		Name: "Open ports",
		Description: "Connects to the 999 most common TCP ports on each of the host's addresses and records the " +
			"open ones (a port scan; off by default).",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Intrusive,
		OptIn:         true,
		Tags:          []string{"network"},
		Observes:      []string{"network.port"},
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
	return nil
}
