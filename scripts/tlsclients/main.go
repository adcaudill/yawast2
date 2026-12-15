// Command tlsclients captures real TLS clients' ClientHellos, for the
// client simulation's profiles (internal/tlsprobe/data/clients.json).
//
//	go run ./scripts/tlsclients -listen 127.0.0.1:8443 -id openssl30 -name "OpenSSL 3.0" -out openssl30.json
//	go run ./scripts/tlsclients merge -into internal/tlsprobe/data/clients.json DIR...
//	go run ./scripts/tlsclients stale -into internal/tlsprobe/data/clients.json -days 21
//
// Capturing, it accepts connections until one sends a ClientHello, records
// the versions, cipher suites, groups, and signature algorithms it offers
// (in its order, GREASE values left out), answers with a handshake_failure
// alert, and writes the profile as JSON. Merging, it replaces the profiles
// in the file with those captured (by ID), keeping the others, in a fixed
// order. scripts/capture-tls-clients.sh runs it against each client the
// machine has; .github/workflows/update-tls-clients.yml on Linux, macOS,
// and Windows.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Profile is what one client offers.
type Profile struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Captured string   `json:"captured"`
	Versions []uint16 `json:"versions"` // offered, highest first
	Suites   []uint16 `json:"suites"`
	Groups   []uint16 `json:"groups"`
	SigAlgs  []uint16 `json:"sigalgs"`
	SNI      bool     `json:"sni"`
}

func grease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func u16s(b []byte) []uint16 {
	var out []uint16
	for i := 0; i+1 < len(b); i += 2 {
		if v := binary.BigEndian.Uint16(b[i:]); !grease(v) {
			out = append(out, v)
		}
	}
	return out
}

// readHello reads one ClientHello (possibly over several records).
func readHello(c net.Conn) ([]byte, error) {
	var msg []byte
	for {
		var h [5]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return nil, err
		}
		if h[0] != 22 {
			return nil, fmt.Errorf("record type %d, not a handshake", h[0])
		}
		body := make([]byte, binary.BigEndian.Uint16(h[3:]))
		if _, err := io.ReadFull(c, body); err != nil {
			return nil, err
		}
		msg = append(msg, body...)
		if len(msg) >= 4 {
			n := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
			if len(msg) >= 4+n {
				if msg[0] != 1 {
					return nil, errors.New("not a ClientHello")
				}
				return msg[4 : 4+n], nil
			}
		}
	}
}

func parse(h []byte, p *Profile) error {
	if len(h) < 35 {
		return errors.New("short ClientHello")
	}
	legacy := binary.BigEndian.Uint16(h)
	i := 34
	i += 1 + int(h[i]) // session ID
	if i+2 > len(h) {
		return errors.New("truncated")
	}
	n := int(binary.BigEndian.Uint16(h[i:]))
	p.Suites = u16s(h[i+2 : i+2+n])
	i += 2 + n
	i += 1 + int(h[i]) // compression
	var versions []uint16
	if i+2 <= len(h) {
		end := i + 2 + int(binary.BigEndian.Uint16(h[i:]))
		i += 2
		for i+4 <= end {
			typ, l := binary.BigEndian.Uint16(h[i:]), int(binary.BigEndian.Uint16(h[i+2:]))
			d := h[i+4 : i+4+l]
			switch typ {
			case 0:
				p.SNI = true
			case 10:
				p.Groups = u16s(d[2:])
			case 13:
				p.SigAlgs = u16s(d[2:])
			case 43:
				versions = u16s(d[1:])
			}
			i += 4 + l
		}
	}
	if len(versions) == 0 { // no supported_versions: legacy_version and below
		for v := legacy; v >= 0x0300; v-- {
			versions = append(versions, v)
		}
	}
	p.Versions = versions
	return nil
}

// order is the profiles' order in clients.json: browsers, platform
// stacks, then libraries, newest first.
var order = []string{"chrome", "firefox", "edge", "apple", "schannel", "java21", "java17", "java11", "java8",
	"openssl", "openssl30", "openssl111", "openssl101", "python", "node", "go"}

func main() {
	run := capture
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "merge":
			run = merge
		case "stale":
			run = stale
		}
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func capture() error {
	id := flag.String("id", "", "the client's ID (chrome, java21, ...)")
	listen := flag.String("listen", "127.0.0.1:8443", "address to listen on")
	name := flag.String("name", "", "the client's name")
	out := flag.String("out", "", "file to write the profile to")
	wait := flag.Duration("wait", 2*time.Minute, "how long to wait for a client")
	flag.Parse()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(*wait))
	for {
		c, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("no client: %w", err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		h, err := readHello(c)
		_, _ = c.Write([]byte{21, 3, 3, 0, 2, 2, 40}) // fatal handshake_failure
		_ = c.Close()
		if err != nil {
			continue // not TLS (a probe): wait for the client
		}
		p := Profile{ID: *id, Name: *name, Captured: time.Now().UTC().Format("2006-01-02")}
		if err := parse(h, &p); err != nil {
			continue
		}
		b, _ := json.MarshalIndent(p, "", "  ")
		if *out == "" {
			fmt.Println(string(b))
			return nil
		}
		return os.WriteFile(*out, append(b, '\n'), 0o600)
	}
}

// merge replaces the profiles in -into with those in the directories
// given (by ID), keeping the rest: a client a run couldn't capture keeps
// its last profile.
func merge() error {
	fs := flag.NewFlagSet("merge", flag.ContinueOnError)
	into := fs.String("into", "internal/tlsprobe/data/clients.json", "the clients file")
	if err := fs.Parse(os.Args[2:]); err != nil {
		return err
	}
	var doc struct {
		Comment string    `json:"comment"`
		Clients []Profile `json:"clients"`
	}
	if b, err := os.ReadFile(*into); err == nil {
		if err := json.Unmarshal(b, &doc); err != nil {
			return err
		}
	}
	byID := map[string]Profile{}
	for _, p := range doc.Clients {
		byID[p.ID] = p
	}
	for _, dir := range fs.Args() {
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, f := range files {
			b, err := os.ReadFile(f) //nolint:gosec // the profiles the workflow captured
			if err != nil {
				return err
			}
			var p Profile
			if json.Unmarshal(b, &p) != nil || p.ID == "" || len(p.Suites) == 0 {
				continue
			}
			// The capture date alone changing isn't a change.
			if old, ok := byID[p.ID]; ok && sameOffer(old, p) {
				continue
			}
			byID[p.ID] = p
		}
	}
	doc.Comment = "ClientHellos captured from real clients by scripts/capture-tls-clients.sh"
	doc.Clients = nil
	for _, id := range order {
		if p, ok := byID[id]; ok {
			doc.Clients = append(doc.Clients, p)
		}
	}
	b, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(*into, append(b, '\n'), 0o600)
}

func sameOffer(a, b Profile) bool {
	return a.Name == b.Name && slices.Equal(a.Versions, b.Versions) && slices.Equal(a.Suites, b.Suites) &&
		slices.Equal(a.Groups, b.Groups) && slices.Equal(a.SigAlgs, b.SigAlgs)
}

// stale lists each profile's capture date, and fails when one is older
// than -days: a client that keeps failing to capture is kept, so its
// profile ages instead of disappearing, and this makes that visible.
func stale() error {
	fs := flag.NewFlagSet("stale", flag.ContinueOnError)
	into := fs.String("into", "internal/tlsprobe/data/clients.json", "the clients file")
	days := fs.Int("days", 21, "the oldest a profile may be")
	if err := fs.Parse(os.Args[2:]); err != nil {
		return err
	}
	b, err := os.ReadFile(*into)
	if err != nil {
		return err
	}
	var doc struct {
		Clients []Profile `json:"clients"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -*days)
	var old []string
	for _, p := range doc.Clients {
		at, err := time.Parse("2006-01-02", p.Captured)
		mark := ""
		if err != nil || at.Before(cutoff) {
			old = append(old, p.ID+" ("+p.Captured+")")
			mark = "  <- stale"
		}
		fmt.Printf("%-12s %s  %s%s\n", p.ID, p.Captured, p.Name, mark)
	}
	if len(old) > 0 {
		return fmt.Errorf("profiles not captured in %d days: %s", *days, strings.Join(old, ", "))
	}
	return nil
}
