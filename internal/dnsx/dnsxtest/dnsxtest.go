// Package dnsxtest runs an in-process DNS server for tests, answering like a
// recursive resolver from a fixed set of records.
package dnsxtest

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/dnsx"
)

// Server answers from Records (in zone file syntax). It follows CNAMEs,
// answers wildcard records ("*.example.com.") for names without records of
// their own, and returns NXDOMAIN for unknown names.
type Server struct {
	Addr    string
	Queries atomic.Int32
	records []dns.RR
	srv     *dns.Server
	fail    sync.Map // name+"/"+type: answer SERVFAIL
}

// Fail makes the server answer SERVFAIL for queries of qtype for name (a
// fully qualified name), as resolvers that mishandle a type do.
func (s *Server) Fail(name string, qtype uint16) {
	s.fail.Store(strings.ToLower(name)+"/"+dns.TypeToString[qtype], true)
}

// Start parses records and serves them on a UDP port until the test ends.
func Start(t testing.TB, records ...string) *Server {
	t.Helper()
	s := &Server{}
	for _, r := range records {
		rr, err := dns.NewRR(r)
		if err != nil {
			t.Fatalf("record %q: %v", r, err)
		}
		s.records = append(s.records, rr)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.Addr = pc.LocalAddr().String()
	started := make(chan struct{})
	s.srv = &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(s.serve), NotifyStartedFunc: func() { close(started) }}
	go func() { _ = s.srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = s.srv.Shutdown() })
	return s
}

// Client returns a dnsx client for the server.
func (s *Server) Client() *dnsx.Client {
	c := dnsx.New([]string{s.Addr})
	return c
}

func (s *Server) lookup(name string) (rrs []dns.RR, exists bool) {
	for _, rr := range s.records {
		if strings.EqualFold(rr.Header().Name, name) {
			rrs = append(rrs, rr)
		}
	}
	if len(rrs) > 0 {
		return rrs, true
	}
	// A wildcard covers names below it with no records of their own.
	if i := strings.IndexByte(name, '.'); i > 0 {
		wild := "*" + name[i:]
		for _, rr := range s.records {
			if strings.EqualFold(rr.Header().Name, wild) {
				c := dns.Copy(rr)
				c.Header().Name = name
				rrs = append(rrs, c)
			}
		}
	}
	// Names with records below them exist (empty non-terminals).
	for _, rr := range s.records {
		if strings.HasSuffix(strings.ToLower(rr.Header().Name), "."+strings.ToLower(name)) {
			exists = true
		}
	}
	return rrs, len(rrs) > 0 || exists
}

func (s *Server) serve(w dns.ResponseWriter, req *dns.Msg) {
	s.Queries.Add(1)
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	q := req.Question[0]
	name := q.Name
	if _, ok := s.fail.Load(strings.ToLower(name) + "/" + dns.TypeToString[q.Qtype]); ok {
		resp.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(resp)
		return
	}
	for range 8 { // follow up to 8 CNAMEs
		rrs, exists := s.lookup(name)
		if !exists {
			if len(resp.Answer) == 0 {
				resp.Rcode = dns.RcodeNameError
			}
			break
		}
		var cname *dns.CNAME
		for _, rr := range rrs {
			switch {
			case rr.Header().Rrtype == q.Qtype:
				resp.Answer = append(resp.Answer, rr)
			case rr.Header().Rrtype == dns.TypeRRSIG && rr.(*dns.RRSIG).TypeCovered == q.Qtype:
				resp.Answer = append(resp.Answer, rr) // signatures, as a DNSSEC-aware server sends them
			case rr.Header().Rrtype == dns.TypeCNAME && q.Qtype != dns.TypeCNAME:
				cname = rr.(*dns.CNAME)
			}
		}
		if cname == nil || len(resp.Answer) > 0 {
			break
		}
		resp.Answer = append(resp.Answer, cname)
		name = cname.Target
	}
	_ = w.WriteMsg(resp)
}
