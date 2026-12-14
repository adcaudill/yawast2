// Package sshx reads what an SSH server shows before anyone signs in: its
// identification banner, the algorithms of its key exchange offer
// (KEXINIT, sent in the clear), its host keys, and the ways it lets a
// user authenticate. It never authenticates.
package sshx

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
)

// Dial opens a TCP connection to the server.
type Dial func(ctx context.Context) (net.Conn, error)

// ClientBanner is the identification string yawast sends.
const ClientBanner = "SSH-2.0-yawast"

// Banner is a server's identification string (RFC 4253 section 4.2).
type Banner struct {
	Raw      string // the whole line, without CR LF
	Proto    string // "2.0", "1.99" (both 1 and 2), "1.5"
	Software string // "OpenSSH_9.6p1"
	Comments string // "Ubuntu-3ubuntu13.4"
	// Product and Version are the software's, normalized: "openssh" and
	// "9.6p1"; Product is the software's name in lower case when it isn't
	// one yawast knows.
	Product, Version string
	// PreLines are lines the server sent before its identification.
	PreLines []string
}

// KexInit is a server's key exchange offer (RFC 4253 section 7.1).
type KexInit struct {
	Kex, HostKey, Ciphers, MACs, Compression []string
}

// Server is what a probe read.
type Server struct {
	Banner Banner
	Kex    *KexInit // nil when the server offered no SSH 2 key exchange
}

var softwarePatterns = []struct {
	product string
	re      *regexp.Regexp
}{
	{"openssh-windows", regexp.MustCompile(`^OpenSSH_for_Windows_([0-9][\w.]*)`)},
	{"openssh", regexp.MustCompile(`^OpenSSH_([0-9][\w.]*)`)},
	{"dropbear", regexp.MustCompile(`^dropbear(?:_([0-9][\w.]*))?$`)},
	{"libssh", regexp.MustCompile(`^libssh[_-]([0-9][\w.]*)`)},
	{"erlang", regexp.MustCompile(`^Erlang/([0-9][\w.]*)`)},
	{"paramiko", regexp.MustCompile(`^paramiko_([0-9][\w.]*)`)},
	{"asyncssh", regexp.MustCompile(`^AsyncSSH_([0-9][\w.]*)`)},
	{"cisco", regexp.MustCompile(`^Cisco-([0-9][\w.]*)`)},
	{"mikrotik", regexp.MustCompile(`^ROSSSH$`)},
	{"golang-x-crypto", regexp.MustCompile(`^Go$`)},
}

// ParseBanner reads an identification line.
func ParseBanner(line string) (Banner, error) {
	line = strings.TrimRight(line, "\r\n")
	b := Banner{Raw: line}
	rest, ok := strings.CutPrefix(line, "SSH-")
	if !ok {
		return b, fmt.Errorf("not an SSH identification: %q", line)
	}
	proto, after, ok := strings.Cut(rest, "-")
	if !ok {
		return b, fmt.Errorf("not an SSH identification: %q", line)
	}
	b.Proto = proto
	b.Software, b.Comments, _ = strings.Cut(after, " ")
	for _, p := range softwarePatterns {
		if m := p.re.FindStringSubmatch(b.Software); m != nil {
			b.Product = p.product
			if len(m) > 1 {
				b.Version = m[1]
			}
			return b, nil
		}
	}
	name, ver, _ := strings.Cut(b.Software, "_")
	if ver == "" {
		name, ver, _ = strings.Cut(b.Software, "-")
	}
	b.Product, b.Version = strings.ToLower(name), ver
	return b, nil
}

// SSH1 reports whether the server takes protocol 1 (1.99 is both).
func (b Banner) SSH1() bool { return strings.HasPrefix(b.Proto, "1.") }

// SSH2 reports whether the server takes protocol 2.
func (b Banner) SSH2() bool { return b.Proto == "2.0" || b.Proto == "1.99" }

// Probe reads the server's banner and, for SSH 2, its key exchange offer.
func Probe(ctx context.Context, dial Dial, timeout time.Duration) (*Server, error) {
	c, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	r := bufio.NewReader(c)
	s := &Server{}
	// RFC 4253: lines before the identification are allowed; it starts
	// with "SSH-".
	for range 50 {
		line, err := r.ReadString('\n')
		if err != nil && line == "" {
			return nil, fmt.Errorf("reading the banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			if s.Banner, err = ParseBanner(line); err != nil {
				return nil, err
			}
			break
		}
		s.Banner.PreLines = append(s.Banner.PreLines, strings.TrimRight(line, "\r\n"))
	}
	if s.Banner.Raw == "" {
		return nil, errors.New("no SSH identification")
	}
	if !s.Banner.SSH2() {
		return s, nil
	}
	if _, err := io.WriteString(c, ClientBanner+"\r\n"); err != nil {
		return s, nil
	}
	for range 10 {
		payload, err := readPacket(r)
		if err != nil {
			return s, nil // the banner alone
		}
		if len(payload) > 0 && payload[0] == 20 { // SSH_MSG_KEXINIT
			k, err := ParseKexInit(payload)
			if err == nil {
				s.Kex = k
			}
			return s, nil
		}
	}
	return s, nil
}

// readPacket reads one unencrypted binary packet (RFC 4253 section 6).
func readPacket(r *bufio.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	pad := int(hdr[4])
	if n < 5 || n > 256*1024 || pad >= int(n) {
		return nil, fmt.Errorf("bad packet length %d", n)
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:len(body)-pad], nil
}

// ParseKexInit reads a KEXINIT payload (its message number included).
func ParseKexInit(p []byte) (*KexInit, error) {
	if len(p) < 17 || p[0] != 20 {
		return nil, errors.New("not a KEXINIT")
	}
	p = p[17:] // message number, cookie
	var lists [10][]string
	for i := range lists {
		if len(p) < 4 {
			return nil, errors.New("short KEXINIT")
		}
		n := int(binary.BigEndian.Uint32(p[:4]))
		if n < 0 || n > len(p)-4 {
			return nil, errors.New("short KEXINIT")
		}
		if n > 0 {
			lists[i] = strings.Split(string(p[4:4+n]), ",")
		}
		p = p[4+n:]
	}
	return &KexInit{Kex: lists[0], HostKey: lists[1], Ciphers: union(lists[2], lists[3]), MACs: union(lists[4], lists[5]),
		Compression: union(lists[6], lists[7])}, nil
}

func union(a, b []string) []string {
	out := append([]string(nil), a...)
	for _, s := range b {
		found := false
		for _, x := range out {
			found = found || x == s
		}
		if !found {
			out = append(out, s)
		}
	}
	return out
}
