package starttls

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// MS-SQL's TDS 7.x protocol negotiates TLS in its PRELOGIN exchange, and
// then carries the TLS handshake inside TDS PRELOGIN packets; once the
// handshake is done, TLS records go over TCP as they are ([MS-TDS] 2.2.6.5
// and 3.3.5.1). (TDS 8.0, SQL Server 2022's strict encryption, starts TLS
// at once, like HTTPS: scan it without --starttls.)

const (
	tdsPrelogin = 0x12 // the PRELOGIN packet type
	tdsReply    = 0x04 // the server's tabular response
	tdsHeader   = 8
	tdsMaxData  = 4096 - tdsHeader // a TDS packet's default size, less its header
)

// mssql sends PRELOGIN asking for encryption and reads the server's
// answer. ENCRYPT_NOT_SUP is a server without TLS; ENCRYPT_OFF still
// encrypts the login, so TLS is negotiated either way.
func mssql(conn net.Conn) error {
	// Options: VERSION (6 bytes) and ENCRYPTION (1 byte), then the
	// terminator; offsets count from the payload's start.
	payload := []byte{
		0x00, 0, 11, 0, 6, // VERSION at 11, 6 bytes
		0x01, 0, 17, 0, 1, // ENCRYPTION at 17, 1 byte
		0xff,
		0, 0, 0, 0, 0, 0, // version: zero (a client's own version is informational)
		0x01, // ENCRYPT_ON
	}
	if _, err := conn.Write(tdsPacket(tdsPrelogin, payload)); err != nil {
		return err
	}
	typ, data, err := readTDS(conn)
	if err != nil {
		return err
	}
	if typ != tdsReply {
		return fmt.Errorf("unexpected TDS packet type %#x", typ)
	}
	enc, ok := preloginOption(data, 0x01)
	if !ok || len(enc) != 1 {
		return errors.New("no ENCRYPTION option in the PRELOGIN response")
	}
	if enc[0] == 0x02 { // ENCRYPT_NOT_SUP
		return ErrNotOffered
	}
	return nil
}

// tdsPacket frames payload as one TDS packet (status: end of message).
func tdsPacket(typ byte, payload []byte) []byte {
	p := make([]byte, tdsHeader, tdsHeader+len(payload))
	p[0], p[1] = typ, 0x01
	binary.BigEndian.PutUint16(p[2:], uint16(tdsHeader+len(payload))) //nolint:gosec // callers keep payloads under a packet's size
	p[6] = 1                                                            // packet ID
	return append(p, payload...)
}

// readTDS reads one TDS packet.
func readTDS(r io.Reader) (byte, []byte, error) {
	h := make([]byte, tdsHeader)
	if _, err := io.ReadFull(r, h); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[2:]))
	if n < tdsHeader {
		return 0, nil, fmt.Errorf("a TDS packet of %d bytes", n)
	}
	data := make([]byte, n-tdsHeader)
	if _, err := io.ReadFull(r, data); err != nil {
		return 0, nil, err
	}
	return h[0], data, nil
}

// preloginOption returns a PRELOGIN option's data.
func preloginOption(data []byte, token byte) ([]byte, bool) {
	for i := 0; i+5 <= len(data) && data[i] != 0xff; i += 5 {
		if data[i] != token {
			continue
		}
		off, n := int(binary.BigEndian.Uint16(data[i+1:])), int(binary.BigEndian.Uint16(data[i+3:]))
		if off+n > len(data) {
			return nil, false
		}
		return data[off : off+n], true
	}
	return nil, false
}

// tdsConn carries a TLS handshake in TDS PRELOGIN packets: what is
// written is framed until the client's Finished (the record after its
// ChangeCipherSpec) has gone, and what is read is unframed while it comes
// in PRELOGIN packets. TDS and TLS can't be confused: a TLS record starts
// with 20 to 24, a PRELOGIN packet with 18. A flight goes as one TDS
// message, as SQL Server expects: framed writes wait until the client
// reads (or writes unframed), then go together.
type tdsConn struct {
	net.Conn
	mu      sync.Mutex
	framing bool // writes are still framed
	sawCCS  bool // the client's ChangeCipherSpec has been written
	out     []byte
	pending []byte
}

func newTDSConn(c net.Conn) *tdsConn { return &tdsConn{Conn: c, framing: true} }

func (t *tdsConn) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.framing {
		t.out = append(t.out, p...)
		t.noteRecords(p)
		return len(p), nil
	}
	if err := t.flush(); err != nil {
		return 0, err
	}
	return t.Conn.Write(p)
}

// flush sends the framed writes waiting as one TDS message: packets of
// the default size, the last marked as the message's end.
func (t *tdsConn) flush() error {
	for id := byte(1); len(t.out) > 0; id++ {
		n := min(len(t.out), tdsMaxData)
		pkt := tdsPacket(tdsPrelogin, t.out[:n])
		pkt[6] = id
		if n < len(t.out) {
			pkt[1] = 0x00 // more packets follow
		}
		if _, err := t.Conn.Write(pkt); err != nil {
			return err
		}
		t.out = t.out[n:]
	}
	return nil
}

// noteRecords follows the client's records: after the write that carries
// the handshake record following its ChangeCipherSpec (its Finished), TLS
// goes unframed.
func (t *tdsConn) noteRecords(p []byte) {
	for i := 0; i+5 <= len(p); {
		typ, n := p[i], int(binary.BigEndian.Uint16(p[i+3:]))
		switch {
		case typ == 20:
			t.sawCCS = true
		case typ == 22 && t.sawCCS:
			defer func() { t.framing = false }() // after this write
		}
		i += 5 + n
	}
}

func (t *tdsConn) Read(p []byte) (int, error) {
	t.mu.Lock()
	err := t.flush()
	t.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if len(t.pending) == 0 {
		head := make([]byte, 1)
		if _, err := io.ReadFull(t.Conn, head); err != nil {
			return 0, err
		}
		if head[0] != tdsPrelogin {
			// An unframed TLS record: hand it on as it comes.
			p[0] = head[0]
			if len(p) == 1 {
				return 1, nil
			}
			n, err := t.Conn.Read(p[1:])
			return n + 1, err
		}
		_, data, err := readTDS(io.MultiReader(bytesReader(head), t.Conn))
		if err != nil {
			return 0, err
		}
		t.pending = data
	}
	n := copy(p, t.pending)
	t.pending = t.pending[n:]
	return n, nil
}

type bytesReader []byte

func (b bytesReader) Read(p []byte) (int, error) {
	if len(b) == 0 {
		return 0, io.EOF
	}
	return copy(p, b), io.EOF
}
