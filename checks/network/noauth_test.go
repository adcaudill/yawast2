package network

import (
	"bufio"
	"bytes"
	"crypto/md5" //nolint:gosec // PostgreSQL's md5 exchange
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// fake runs serve on one end of a pipe and the probe on the other.
func fake(t *testing.T, p noAuthProbe, serve func(c net.Conn)) string {
	t.Helper()
	a, b := net.Pipe()
	go func() { defer b.Close(); serve(b) }()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	how, _ := p(a)
	_ = a.Close()
	return how
}

func lineServer(reply string) func(net.Conn) {
	return func(c net.Conn) {
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = io.WriteString(c, reply)
	}
}

func mysqlServer(accept bool) func(net.Conn) {
	return func(c net.Conn) {
		hs := append([]byte{10}, []byte("8.4.0\x00")...)
		hs = append(hs, make([]byte, 30)...)
		hs = append(hs, []byte("caching_sha2_password\x00")...)
		_ = writeMySQL(c, 0, hs)
		_, resp, err := mysqlPacket(c)
		if err != nil {
			return
		}
		user := resp[32:]
		empty := bytes.HasPrefix(user, []byte("root\x00\x00"))
		if accept && empty {
			_ = writeMySQL(c, 2, []byte{0x01, 0x03})
			_ = writeMySQL(c, 3, []byte{0x00, 0, 0, 2, 0, 0, 0})
			return
		}
		_ = writeMySQL(c, 2, append([]byte{0xff, 0x15, 0x04}, []byte("#28000Access denied")...))
	}
}

func pgServer(method uint32, password string) func(net.Conn) {
	return func(c net.Conn) {
		var n [4]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return
		}
		_, _ = io.ReadFull(c, make([]byte, binary.BigEndian.Uint32(n[:])-4))
		send := func(t byte, p []byte) {
			_, _ = c.Write(append(append([]byte{t}, binary.BigEndian.AppendUint32(nil, uint32(len(p)+4))...), p...)) //nolint:gosec // lengths of small, bounded messages
		}
		salt := []byte{1, 2, 3, 4}
		switch method {
		case 0:
			send('R', []byte{0, 0, 0, 0})
			return
		case 5:
			send('R', append([]byte{0, 0, 0, 5}, salt...))
		default:
			send('R', binary.BigEndian.AppendUint32(nil, method))
			if method == 10 {
				return
			}
		}
		var h [5]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(h[1:])-4)
		_, _ = io.ReadFull(c, body)
		got := strings.TrimRight(string(body), "\x00")
		inner := md5.Sum([]byte(password + "postgres"))                         //nolint:gosec // the protocol's
		outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), salt...)) //nolint:gosec // the protocol's
		if got == "md5"+hex.EncodeToString(outer[:]) || (method == 3 && got == password) {
			send('R', []byte{0, 0, 0, 0})
			return
		}
		send('E', []byte("SFATAL\x00Mpassword authentication failed\x00\x00"))
	}
}

func TestNoAuthProbes(t *testing.T) {
	t.Parallel()
	es := probeHTTP("/", `"cluster_name"`, "es open")
	for _, tt := range []struct {
		name  string
		p     noAuthProbe
		serve func(net.Conn)
		want  bool
	}{
		{"redis open", probeRedis, lineServer("+PONG\r\n"), true},
		{"redis with a password", probeRedis, lineServer("-NOAUTH Authentication required.\r\n"), false},
		{"memcached", probeMemcached, lineServer("VERSION 1.6.47\r\n"), true},
		{"memcached with SASL", probeMemcached, lineServer("ERROR\r\n"), false},
		{"elasticsearch open", es, func(c net.Conn) {
			_, _ = bufio.NewReader(c).ReadString('\n')
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"cluster_name\":\"docker-cluster\"}")
		}, true},
		{"elasticsearch secured", es, func(c net.Conn) {
			_, _ = bufio.NewReader(c).ReadString('\n')
			_, _ = io.WriteString(c, "HTTP/1.1 401 Unauthorized\r\n\r\n{\"error\":{\"cluster_name\":\"x\"}}")
		}, false},
		{"mysql root, no password", probeMySQL, mysqlServer(true), true},
		{"mysql root with a password", probeMySQL, mysqlServer(false), false},
		{"postgres trust", probePostgres, pgServer(0, ""), true},
		{"postgres md5 postgres", probePostgres, pgServer(5, "postgres"), true},
		{"postgres md5 other", probePostgres, pgServer(5, "Other-pass-1"), false},
		{"postgres cleartext postgres", probePostgres, pgServer(3, "postgres"), true},
		{"postgres scram", probePostgres, pgServer(10, ""), false},
	} {
		if got := fake(t, tt.p, tt.serve) != ""; got != tt.want {
			t.Errorf("%s: reported %v, want %v", tt.name, got, tt.want)
		}
	}
}
