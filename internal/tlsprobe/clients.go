package tlsprobe

import (
	_ "embed"
	"encoding/json"
	"slices"
	"sync"
)

//go:embed data/clients.json
var clientsJSON []byte

// ClientProfile is what a real client offers in its ClientHello, captured
// from the client itself (scripts/update-tls-clients.sh).
type ClientProfile struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Captured string   `json:"captured"`
	Versions []uint16 `json:"versions"` // highest first
	Suites   []uint16 `json:"suites"`   // in the client's order
	Groups   []uint16 `json:"groups"`   // in the client's order
	SigAlgs  []uint16 `json:"sigalgs"`
}

// Current reports a client that's in use today (not a legacy library
// kept for its users' sake).
func (c ClientProfile) Current() bool {
	switch c.ID {
	case "openssl101", "openssl111", "java8":
		return false
	}
	return true
}

var (
	clientsOnce sync.Once
	clients     []ClientProfile
	clientsErr  error
)

// Clients returns the embedded client profiles.
func Clients() ([]ClientProfile, error) {
	clientsOnce.Do(func() {
		var doc struct {
			Clients []ClientProfile `json:"clients"`
		}
		clientsErr = json.Unmarshal(clientsJSON, &doc)
		clients = doc.Clients
	})
	return clients, clientsErr
}

// Negotiated is what a client would negotiate with a server, as simulated
// from the server's enumeration.
type Negotiated struct {
	Client  ClientProfile
	OK      bool
	Version uint16
	Suite   uint16
	Group   uint16 // 0 for RSA key exchange, or unknown
	Reason  string // why it fails, when !OK
}

// Simulate works out what client would negotiate with the server res
// describes: the highest version both support, then the suite (by the
// server's order when it enforces one, else the client's), and the group.
// It sends nothing. It's a model: a server choosing by rules the
// enumeration can't see (ChaCha20 for clients that prefer it, a group
// for a key share) may choose otherwise.
func Simulate(res *Result, reg *Registry, client ClientProfile) Negotiated {
	n := Negotiated{Client: client}
	for _, v := range client.Versions {
		if res.Supports(v) {
			n.Version = v
			break
		}
	}
	if n.Version == 0 {
		n.Reason = "no protocol version in common"
		return n
	}
	server := res.Suites[n.Version]
	common := func(pred func(Suite) bool) []uint16 {
		var out []uint16
		first, second := server, client.Suites
		if !res.ServerOrder[n.Version] {
			first, second = client.Suites, server
		}
		for _, id := range first {
			if !slices.Contains(second, id) {
				continue
			}
			if s, ok := reg.Suite(id); ok && pred(s) {
				out = append(out, id)
			}
		}
		return out
	}
	if n.Version == TLS13 {
		cands := common(func(Suite) bool { return true })
		if len(cands) == 0 {
			n.Reason = "no TLS 1.3 cipher suite in common"
			return n
		}
		n.Group = pickGroup(res.Groups13, client.Groups)
		if n.Group == 0 {
			n.Reason = "no TLS 1.3 group in common"
			return n
		}
		n.Suite, n.OK = cands[0], true
		return n
	}
	curve := pickGroup(res.Groups12, client.Groups)
	cands := common(func(s Suite) bool { return !s.ECDHE() || curve != 0 })
	if len(cands) == 0 {
		n.Reason = "no cipher suite in common in " + VersionName(n.Version)
		return n
	}
	n.Suite = cands[0]
	if s, _ := reg.Suite(n.Suite); s.ECDHE() {
		n.Group = curve
	}
	n.OK = true
	return n
}

// pickGroup chooses the group: the client's first (its key share, in TLS
// 1.3) when the server supports it, else the first of the server's
// (listed in its preference) the client supports; 0 when none.
func pickGroup(server, client []uint16) uint16 {
	if len(client) > 0 && slices.Contains(server, client[0]) {
		return client[0]
	}
	for _, g := range server {
		if slices.Contains(client, g) {
			return g
		}
	}
	return 0
}
