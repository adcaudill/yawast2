package network

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // PostgreSQL's md5 password exchange
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
)

const ruleNoAuth = "network.service.no-auth"

// noAuthTimeout bounds one probe.
const noAuthTimeout = 5 * time.Second

// noAuthProbe signs in to an open database's port as anyone may: without
// credentials, or with its documented default. It returns what it did that
// worked ("" when it was refused). It reads nothing but the server's own
// version or status, and writes nothing.
type noAuthProbe func(c net.Conn) (string, error)

// noAuthProbes are the databases probed, by port.
var noAuthProbes = map[int]noAuthProbe{
	6379:  probeRedis,
	11211: probeMemcached,
	9200:  probeHTTP("/", `"cluster_name"`, "Elasticsearch answered GET / (its cluster's name and version) without credentials"),
	5984:  probeHTTP("/_all_dbs", "[", "CouchDB listed its databases (GET /_all_dbs) without credentials"),
	3306:  probeMySQL,
	5432:  probePostgres,
}

// probeNoAuth runs the port's probe, if it has one.
func probeNoAuth(ctx context.Context, env *engine.Env, port int, hostPort string) string {
	p, ok := noAuthProbes[port]
	if !ok {
		return ""
	}
	dctx, cancel := context.WithTimeout(ctx, noAuthTimeout)
	defer cancel()
	c, err := env.HTTP.Dial(dctx, &url.URL{Scheme: "tcp", Host: hostPort})
	if err != nil {
		return ""
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(noAuthTimeout))
	how, err := p(c)
	if err != nil {
		env.Log.Debug("database probe", "port", port, "err", err)
		return ""
	}
	return how
}

// probeRedis sends PING: +PONG without AUTH means no password.
func probeRedis(c net.Conn) (string, error) {
	if _, err := io.WriteString(c, "PING\r\n"); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(line, "+PONG") {
		return "Redis answered PING with PONG without a password (AUTH)", nil
	}
	return "", nil
}

// probeMemcached asks for the version: Memcached answering it takes
// commands from anyone (it has no authentication unless built with SASL,
// which refuses this).
func probeMemcached(c net.Conn) (string, error) {
	if _, err := io.WriteString(c, "version\r\n"); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(line, "VERSION ") {
		return "Memcached answered a command (version: " + strings.TrimSpace(strings.TrimPrefix(line, "VERSION ")) + ") without authentication", nil
	}
	return "", nil
}

// probeHTTP GETs path from an HTTP database: a 200 whose body has want
// means no credentials are needed.
func probeHTTP(path, want, how string) noAuthProbe {
	return func(c net.Conn) (string, error) {
		if _, err := io.WriteString(c, "GET "+path+" HTTP/1.0\r\nHost: localhost\r\nAccept: application/json\r\n\r\n"); err != nil {
			return "", err
		}
		b, err := io.ReadAll(io.LimitReader(c, 64<<10))
		if err != nil && len(b) == 0 {
			return "", err
		}
		head, body, _ := bytes.Cut(b, []byte("\r\n\r\n"))
		if bytes.HasPrefix(head, []byte("HTTP/1.")) && bytes.Contains(bytes.SplitN(head, []byte("\r\n"), 2)[0], []byte(" 200")) &&
			bytes.Contains(body, []byte(want)) {
			return how, nil
		}
		return "", nil
	}
}

// mysqlPacket reads one MySQL packet: its sequence number and payload.
func mysqlPacket(r io.Reader) (byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if n > 1<<20 {
		return 0, nil, errors.New("mysql: packet too large")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return h[3], p, err
}

func writeMySQL(w io.Writer, seq byte, p []byte) error {
	h := []byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), seq} //nolint:gosec // lengths of small, bounded messages
	_, err := w.Write(append(h, p...))
	return err
}

// probeMySQL signs in as root with an empty password, the default of many
// installations and images: the server's OK means it took it.
func probeMySQL(c net.Conn) (string, error) {
	r := bufio.NewReader(c)
	_, hs, err := mysqlPacket(r)
	if err != nil {
		return "", err
	}
	if len(hs) < 1 || hs[0] != 10 {
		return "", errors.New("mysql: not a version 10 handshake")
	}
	version := ""
	if end := bytes.IndexByte(hs[1:], 0); end >= 0 {
		version = string(hs[1 : 1+end])
	}
	// The plugin the server named, at the end of its handshake.
	plugin := "mysql_native_password"
	if i := bytes.LastIndex(hs, []byte("_password")); i > 0 {
		start := bytes.LastIndexByte(hs[:i], 0) + 1
		plugin = string(hs[start : i+len("_password")])
	}
	const (
		clientLongPassword = 0x1
		clientProtocol41   = 0x200
		clientSecureConn   = 0x8000
		clientPluginAuth   = 0x80000
	)
	var resp bytes.Buffer
	_ = binary.Write(&resp, binary.LittleEndian, uint32(clientLongPassword|clientProtocol41|clientSecureConn|clientPluginAuth))
	_ = binary.Write(&resp, binary.LittleEndian, uint32(1<<24))
	resp.WriteByte(33) // utf8
	resp.Write(make([]byte, 23))
	resp.WriteString("root\x00")
	resp.WriteByte(0) // no auth response: the empty password
	resp.WriteString(plugin + "\x00")
	if err := writeMySQL(c, 1, resp.Bytes()); err != nil {
		return "", err
	}
	for range 4 {
		seq, p, err := mysqlPacket(r)
		if err != nil || len(p) == 0 {
			return "", err
		}
		switch p[0] {
		case 0x00:
			return "MySQL (" + version + ") signed in root with an empty password", nil
		case 0xff:
			return "", nil
		case 0xfe: // switch to another plugin: still the empty password
			if err := writeMySQL(c, seq+1, nil); err != nil {
				return "", err
			}
		case 0x01: // more data (caching_sha2's fast-auth result): read on
		default:
			return "", nil
		}
	}
	return "", nil
}

// pgMessage reads one PostgreSQL backend message.
func pgMessage(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(h[1:])) - 4
	if n < 0 || n > 1<<20 {
		return 0, nil, errors.New("postgres: bad length")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return h[0], p, err
}

// probePostgres starts a session as postgres: one with no password asked
// (trust), or with the password postgres (cleartext or md5; SCRAM isn't
// tried), is reported.
func probePostgres(c net.Conn) (string, error) {
	var sm bytes.Buffer
	_ = binary.Write(&sm, binary.BigEndian, uint32(196608)) // protocol 3.0
	sm.WriteString("user\x00postgres\x00database\x00postgres\x00\x00")
	msg := binary.BigEndian.AppendUint32(nil, uint32(sm.Len()+4)) //nolint:gosec // lengths of small, bounded messages
	if _, err := c.Write(append(msg, sm.Bytes()...)); err != nil {
		return "", err
	}
	r := bufio.NewReader(c)
	tried := false
	for range 4 {
		t, p, err := pgMessage(r)
		if err != nil {
			return "", err
		}
		if t != 'R' || len(p) < 4 {
			return "", nil // an error ('E'), or something else
		}
		var pw string
		switch binary.BigEndian.Uint32(p) {
		case 0:
			_, _ = c.Write([]byte{'X', 0, 0, 0, 4})
			if tried {
				return "PostgreSQL signed in postgres with the password postgres", nil
			}
			return "PostgreSQL signed in postgres without a password (trust)", nil
		case 3:
			pw = "postgres"
		case 5:
			if len(p) < 8 || tried {
				return "", nil
			}
			inner := md5.Sum([]byte("postgres" + "postgres"))                         //nolint:gosec // the protocol's
			outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), p[4:8]...)) //nolint:gosec // the protocol's
			pw = "md5" + hex.EncodeToString(outer[:])
		default:
			return "", nil // SCRAM, Kerberos, ...
		}
		if tried {
			return "", nil
		}
		tried = true
		body := append([]byte(pw), 0)
		out := append([]byte{'p'}, binary.BigEndian.AppendUint32(nil, uint32(len(body)+4))...) //nolint:gosec // lengths of small, bounded messages
		if _, err := c.Write(append(out, body...)); err != nil {
			return "", err
		}
	}
	return "", nil
}
