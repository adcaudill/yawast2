// Package dnsx sends DNS queries for the DNS checks: record types the
// standard library's resolver does not offer (CAA, DNSKEY, SRV with
// details), through the system's resolvers or ones given with --dns-server.
//
// DNS queries go to resolvers directly; they cannot pass through --proxy.
package dnsx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Fallback resolvers, used only when the system's configuration cannot be
// read (as on Windows) and none were given.
var Fallback = []string{"1.1.1.1:53", "8.8.8.8:53"}

// Client queries a list of recursive resolvers in order.
type Client struct {
	Servers []string // host:port
	Timeout time.Duration
	// Source says where Servers came from: "system", "flag", or "fallback".
	Source string
}

// New returns a client for the given servers (host or host:port), or the
// system's resolvers if none are given.
func New(servers []string) *Client {
	if len(servers) > 0 {
		out := make([]string, len(servers))
		for i, s := range servers {
			if _, _, err := net.SplitHostPort(s); err != nil {
				s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
			}
			out[i] = s
		}
		return &Client{Servers: out, Timeout: 5 * time.Second, Source: "flag"}
	}
	if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cfg.Servers) > 0 {
		var out []string
		for _, s := range cfg.Servers {
			out = append(out, net.JoinHostPort(s, cfg.Port))
		}
		return &Client{Servers: out, Timeout: 5 * time.Second, Source: "system"}
	}
	return &Client{Servers: Fallback, Timeout: 5 * time.Second, Source: "fallback"}
}

// ErrNoAnswer reports that no resolver answered.
var ErrNoAnswer = errors.New("no DNS server answered")

// Query asks for name's records of type qtype, returning the response (an
// NXDOMAIN or empty answer is a response, not an error). Truncated UDP
// answers are retried over TCP.
func (c *Client) Query(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	return c.query(ctx, name, qtype, false)
}

func (c *Client) query(ctx context.Context, name string, qtype uint16, dnssec bool) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true
	m.SetEdns0(4096, dnssec)
	last := ErrNoAnswer
	for _, server := range c.Servers {
		for _, network := range []string{"udp", "tcp"} {
			cl := &dns.Client{Net: network, Timeout: c.Timeout, UDPSize: 4096}
			resp, _, err := cl.ExchangeContext(ctx, m, server)
			if err != nil {
				last = err
				if network == "udp" && ctx.Err() == nil {
					continue // an oversized or mangled UDP answer: retry over TCP
				}
				break // next server
			}
			if resp.Truncated && network == "udp" {
				continue // retry over TCP
			}
			if resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError {
				return resp, nil
			}
			last = errors.New(dns.RcodeToString[resp.Rcode])
			break
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, last
}

// Records returns the answer records of type qtype for name, following
// CNAMEs as the resolver does (the CNAME records themselves are omitted).
func (c *Client) Records(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	resp, err := c.Query(ctx, name, qtype)
	if err != nil {
		return nil, err
	}
	var out []dns.RR
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == qtype {
			out = append(out, rr)
		}
	}
	return out, nil
}

// CNAME returns the target if name itself is a CNAME.
func (c *Client) CNAME(ctx context.Context, name string) (string, bool) {
	resp, err := c.Query(ctx, name, dns.TypeCNAME)
	if err != nil {
		return "", false
	}
	for _, rr := range resp.Answer {
		if cn, ok := rr.(*dns.CNAME); ok && strings.EqualFold(cn.Hdr.Name, dns.Fqdn(name)) {
			return strings.TrimSuffix(cn.Target, "."), true
		}
	}
	return "", false
}

// Addrs returns name's IPv4 and IPv6 addresses.
func (c *Client) Addrs(ctx context.Context, name string) []netip.Addr {
	var out []netip.Addr
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		rrs, err := c.Records(ctx, name, t)
		if err != nil {
			continue
		}
		for _, rr := range rrs {
			var ip net.IP
			switch r := rr.(type) {
			case *dns.A:
				ip = r.A
			case *dns.AAAA:
				ip = r.AAAA
			}
			if a, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, a.Unmap())
			}
		}
	}
	return out
}

// PTR returns the reverse DNS name of addr, if any.
func (c *Client) PTR(ctx context.Context, addr netip.Addr) string {
	rev, err := dns.ReverseAddr(addr.String())
	if err != nil {
		return ""
	}
	rrs, err := c.Records(ctx, rev, dns.TypePTR)
	if err != nil || len(rrs) == 0 {
		return ""
	}
	return strings.TrimSuffix(rrs[0].(*dns.PTR).Ptr, ".")
}

// Signed returns the answer records of type qtype for name, and whether
// they are DNSSEC-signed: the resolver validated them (the AD flag) or
// returned signatures (RRSIG records) covering them. Signatures from a
// resolver that does not validate are not checked here.
func (c *Client) Signed(ctx context.Context, name string, qtype uint16) ([]dns.RR, bool, error) {
	resp, err := c.query(ctx, name, qtype, true)
	if err != nil {
		return nil, false, err
	}
	var out []dns.RR
	signed := resp.AuthenticatedData
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.RRSIG:
			signed = signed || v.TypeCovered == qtype
		default:
			if rr.Header().Rrtype == qtype {
				out = append(out, rr)
			}
		}
	}
	return out, signed && len(out) > 0, nil
}
