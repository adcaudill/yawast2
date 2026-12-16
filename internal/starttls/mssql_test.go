package starttls

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
)

// serverTDS is the server's side of TLS in TDS: reads unframe PRELOGIN
// packets and writes are framed, until raw is set (after the handshake).
type serverTDS struct {
	net.Conn
	raw     bool
	pending []byte
}

func (s *serverTDS) Read(p []byte) (int, error) {
	if s.raw {
		return s.Conn.Read(p)
	}
	if len(s.pending) == 0 {
		typ, data, err := readTDS(s.Conn)
		if err != nil {
			return 0, err
		}
		if typ != tdsPrelogin {
			return 0, io.ErrUnexpectedEOF
		}
		s.pending = data
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *serverTDS) Write(p []byte) (int, error) {
	if s.raw {
		return s.Conn.Write(p)
	}
	_, err := s.Conn.Write(tdsPacket(tdsPrelogin, p))
	return len(p), err
}

// fakeSQLServer answers PRELOGIN with encryption (enc: 0 off, 2 not
// supported), runs TLS in TDS, and echoes a line over it.
func fakeSQLServer(t *testing.T, enc byte) string {
	t.Helper()
	root := tlsxtest.NewRoot(t, "TDS Root")
	key := tlsxtest.Key(t)
	leaf, _ := root.Issue(t, tlsxtest.Template("sql.test"), key)
	// TDS 7.x carries TLS 1.2 at most, as SQL Server does.
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12} //nolint:gosec // see above
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if typ, _, err := readTDS(c); err != nil || typ != tdsPrelogin {
					return
				}
				reply := []byte{0x00, 0, 11, 0, 6, 0x01, 0, 17, 0, 1, 0xff, 16, 0, 0x10, 0x1b, 0, 0, enc}
				_, _ = c.Write(tdsPacket(tdsReply, reply))
				if enc == 0x02 {
					return
				}
				wrapped := &serverTDS{Conn: c}
				tc := tls.Server(wrapped, cfg)
				if tc.Handshake() != nil {
					return
				}
				wrapped.raw = true
				buf := make([]byte, 64)
				n, _ := tc.Read(buf)
				_, _ = tc.Write(buf[:n])
			}()
		}
	}()
	return ln.Addr().String()
}

func TestMSSQL(t *testing.T) {
	conn, err := net.Dial("tcp", fakeSQLServer(t, 0x00))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	up, err := UpgradeConn(context.Background(), conn, "mssql", "sql.test")
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(up, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test certificate
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS in TDS: %v", err)
	}
	// After the handshake TLS goes unframed: an echo proves both sides agree.
	if _, err := tc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(tc, got); err != nil || string(got) != "ping" {
		t.Errorf("echo %q, %v", got, err)
	}
	if err := Upgrade(context.Background(), conn, "mssql", "sql.test"); err == nil {
		t.Error("Upgrade can't frame MS-SQL's handshake, and should say so")
	}
}

func TestMSSQLNotOffered(t *testing.T) {
	conn, err := net.Dial("tcp", fakeSQLServer(t, 0x02))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := UpgradeConn(context.Background(), conn, "mssql", ""); err == nil || !bytes.Contains([]byte(err.Error()), []byte(ErrNotOffered.Error())) {
		t.Errorf("ENCRYPT_NOT_SUP: %v", err)
	}
}

// TestTDSFlight: framed writes wait for the client's next read and go as
// one TDS message, as SQL Server needs a flight; after the Finished (the
// handshake record after a ChangeCipherSpec), writes go unframed.
func TestTDSFlight(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close(); _ = server.Close() }()
	tc := newTDSConn(client)
	cke := []byte{22, 3, 3, 0, 1, 0x10}
	ccs := []byte{20, 3, 3, 0, 1, 1}
	fin := []byte{22, 3, 3, 0, 1, 0x14}
	app := []byte{23, 3, 3, 0, 1, 0x41}
	go func() {
		for _, rec := range [][]byte{cke, ccs, fin} {
			_, _ = tc.Write(rec)
		}
		_, _ = tc.Write(app) // flushes the flight, then goes unframed
	}()
	typ, data, err := readTDS(server)
	if err != nil || typ != tdsPrelogin || !bytes.Equal(data, bytes.Join([][]byte{cke, ccs, fin}, nil)) {
		t.Fatalf("the flight as one TDS message: %#x %x %v", typ, data, err)
	}
	raw := make([]byte, len(app))
	if _, err := io.ReadFull(server, raw); err != nil || !bytes.Equal(raw, app) {
		t.Errorf("after the Finished, unframed: %x %v", raw, err)
	}
}
