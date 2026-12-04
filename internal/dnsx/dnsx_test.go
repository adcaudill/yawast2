package dnsx_test

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
)

func TestClient(t *testing.T) {
	srv := dnsxtest.Start(t,
		"www.example.com. 300 IN CNAME example.com.",
		"example.com. 300 IN A 192.0.2.10",
		"example.com. 300 IN AAAA 2001:db8::10",
		"example.com. 300 IN TXT \"v=spf1 -all\"",
		"10.2.0.192.in-addr.arpa. 300 IN PTR host.example.com.",
	)
	ctx := context.Background()
	c := srv.Client()

	if got := fmt.Sprint(c.Addrs(ctx, "www.example.com")); got != "[192.0.2.10 2001:db8::10]" {
		t.Errorf("addrs through a CNAME: %s", got)
	}
	if target, ok := c.CNAME(ctx, "www.example.com"); !ok || target != "example.com" {
		t.Errorf("CNAME = %q, %v", target, ok)
	}
	if _, ok := c.CNAME(ctx, "example.com"); ok {
		t.Error("example.com is not a CNAME")
	}
	if txt, err := c.Records(ctx, "example.com", dns.TypeTXT); err != nil || len(txt) != 1 {
		t.Errorf("TXT: %v %v", txt, err)
	}
	if ptr := c.PTR(ctx, c.Addrs(ctx, "example.com")[0]); ptr != "host.example.com" {
		t.Errorf("PTR = %q", ptr)
	}
	resp, err := c.Query(ctx, "missing.example.com", dns.TypeA)
	if err != nil || resp.Rcode != dns.RcodeNameError {
		t.Errorf("NXDOMAIN is an answer, not an error: %v %v", resp, err)
	}
}

func TestClientFallsBackToNextServer(t *testing.T) {
	srv := dnsxtest.Start(t, "example.com. 300 IN A 192.0.2.10")
	// A closed port first: the client moves on to the next server.
	l, _ := net.ListenPacket("udp", "127.0.0.1:0")
	dead := l.LocalAddr().String()
	_ = l.Close()
	c := dnsx.New([]string{dead, srv.Addr})
	c.Timeout = 300 * time.Millisecond
	if got := c.Addrs(context.Background(), "example.com"); len(got) != 1 {
		t.Errorf("addrs = %v", got)
	}
	if c.Source != "flag" || dnsx.New([]string{"192.0.2.53"}).Servers[0] != "192.0.2.53:53" {
		t.Error("server list from the flag")
	}
}
