package tlscheck

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleTicketKeyNotRotated = "tls.ticket.key-not-rotated"

// ticketKeyMinAge is how long a ticket key must have gone unchanged, by a
// baseline report, to be reported: rotating at least daily is the common
// advice (Mozilla's, and RFC 8446 §8's reasoning).
const ticketKeyMinAge = 24 * time.Hour

func init() { engine.Register(TicketKey{}) }

// TicketKey follows the server's session ticket encryption key by the key
// name its tickets carry (tlsprobe.TicketKey): the name is an observation,
// with the server's other addresses (DNS round robin) that share the key.
// Given a baseline report (--baseline) from a day or more earlier that saw
// the same name, the key hasn't been rotated since: anyone who obtains it
// can decrypt every recorded session resumed with its tickets, which
// undoes forward secrecy for them.
type TicketKey struct{}

func (TicketKey) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.ticket-key",
		Name: "Session ticket key rotation",
		Description: "Reads the key name in the server's session tickets, at each of its addresses, and with --baseline " +
			"reports a key unchanged for a day or more.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Safe,
		Tags:          []string{"tls"},
		Rules:         []string{ruleTicketKeyNotRotated},
		Observes:      []string{"tls.ticket-key"},
	}
}

func (TicketKey) Run(ctx context.Context, env *engine.Env) error {
	addr, serverName, ok := target(env)
	if !ok {
		return nil
	}
	p, err := newProber(env, addr, serverName)
	if err != nil {
		return err
	}
	res := scanResult(ctx, env, p)
	if len(res.Versions) == 0 {
		return nil
	}
	k, err := p.TicketKey(ctx, res)
	switch {
	case tlsprobe.IsNoTicket(err):
		return nil // no tickets, no key to rotate
	case err != nil:
		env.Note("the session ticket key could not be read: " + err.Error())
		return nil
	case k.Varies:
		env.Observe(finding.Observation{Kind: "tls.ticket-key", Subject: addr, Value: "varies",
			Data: map[string]string{"version": tlsprobe.VersionName(k.Version),
				"why": "two tickets in a row start differently: the server rotates per ticket, or its tickets aren't in " +
					"RFC 5077's format, so the key can't be followed"}})
		return nil
	}
	name := hex.EncodeToString(k.Name)
	data := map[string]string{"version": tlsprobe.VersionName(k.Version), "lifetime_hint": strconv.FormatUint(uint64(k.Lifetime), 10) + "s"}
	if same, other := ticketKeyAddresses(ctx, env, addr, serverName, res, name); len(same)+len(other) > 0 {
		if len(same) > 0 {
			data["same_key_at"] = strings.Join(same, ", ")
		}
		if len(other) > 0 {
			data["other_keys_at"] = strings.Join(other, ", ")
		}
	}
	env.Observe(finding.Observation{Kind: "tls.ticket-key", Subject: addr, Value: name, Data: data})

	prev, at := env.Settings.PreviousTicketKeys[addr], env.Settings.PreviousAt
	if prev != name || at.IsZero() {
		return nil
	}
	age := time.Since(at)
	if age < ticketKeyMinAge {
		return nil
	}
	days := int(age.Hours() / 24)
	emit(env, finding.Finding{RuleID: ruleTicketKeyNotRotated, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: siteURL(env, addr)},
		Evidence: finding.Evidence{Highlight: name, Data: map[string]string{
			"key_name": name, "seen_since": at.UTC().Format(time.RFC3339), "days": strconv.Itoa(days),
			"lifetime_hint": data["lifetime_hint"], "version": data["version"],
			"how": fmt.Sprintf("the baseline report, from %d days earlier, saw the same ticket key name", days),
		}}})
	return nil
}

// ticketKeyAddresses reads the ticket key at the host's other addresses
// (up to maxAddresses): those with the same key name, and those with
// another.
func ticketKeyAddresses(ctx context.Context, env *engine.Env, addr, serverName string, res *tlsprobe.Result, name string) (same, other []string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return nil, nil
	}
	addrs, pinned := env.HTTP.Addresses(ctx, host)
	for _, a := range addrs {
		if a == pinned || len(same)+len(other) == maxAddresses {
			continue
		}
		p, err := tlsprobe.New(dialer(env, net.JoinHostPort(a, port)), serverName)
		if err != nil {
			continue
		}
		k, err := p.TicketKey(ctx, res)
		if err != nil || k.Varies {
			continue
		}
		if hex.EncodeToString(k.Name) == name {
			same = append(same, a)
		} else {
			other = append(other, a)
		}
	}
	sort.Strings(same)
	sort.Strings(other)
	return same, other
}
