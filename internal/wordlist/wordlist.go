// Package wordlist provides the embedded file and directory wordlists used
// for content discovery, and loads custom ones.
//
// The embedded lists come from yawast-ng (resources/common_file.txt,
// common_dir.txt, srv.txt, subdomains.txt, and common_ports.json), which built them from SecLists
// (https://github.com/danielmiessler/SecLists, MIT); see THIRD_PARTY.md.
package wordlist

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/datafile"
)

//go:embed files.txt
var embeddedFiles []byte

//go:embed dirs.txt
var embeddedDirs []byte

//go:embed srv.txt
var embeddedSRV []byte

//go:embed subdomains.txt
var embeddedSubdomains []byte

//go:embed ports.txt
var embeddedPorts []byte

// Port is a TCP port in the port list, with its usual service.
type Port struct {
	Number     int
	Name, Desc string
}

// Ports returns the embedded list of common TCP ports (yawast-ng's
// common_ports.json, from nmap's services list), most common first.
func Ports() []Port {
	var out []Port
	for _, line := range strings.Split(string(embeddedPorts), "\n") {
		f := strings.SplitN(line, "\t", 3)
		if len(f) < 3 {
			continue
		}
		n, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		out = append(out, Port{Number: n, Name: f[1], Desc: f[2]})
	}
	return out
}

// SRV returns the embedded list of SRV service names (such as _sip._tcp).
func SRV() []string { return Parse(embeddedSRV) }

// Subdomains returns the embedded list of common subdomain labels.
func Subdomains() []string { return Parse(embeddedSubdomains) }

// Files returns the embedded common-files wordlist.
func Files() []string { return Parse(embeddedFiles) }

// Dirs returns the embedded common-directories wordlist.
func Dirs() []string { return Parse(embeddedDirs) }

// Load reads a wordlist from a file path or http(s) URL.
func Load(ctx context.Context, spec string) ([]string, error) {
	data, err := datafile.Read(ctx, spec, 32<<20)
	if err != nil {
		return nil, err
	}
	words := Parse(data)
	if len(words) == 0 {
		return nil, errors.New("wordlist " + spec + " has no entries")
	}
	return words, nil
}

// Parse returns a wordlist's entries in order: one per line, trimmed,
// without leading or trailing slashes, skipping blank lines and comments
// (lines starting with "#"), and without duplicates.
func Parse(data []byte) []string {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		w := strings.Trim(strings.TrimSpace(sc.Text()), "/")
		if w == "" || strings.HasPrefix(w, "#") || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}
