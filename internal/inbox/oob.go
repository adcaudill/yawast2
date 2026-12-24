package inbox

import (
	"context"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/oob"
)

// oobBackend is an interactsh inbox: each address it makes is
// <tag>@<host> on the scan's interactsh server, whose SMTP service accepts
// mail to any address at its hosts and records the whole message (an
// "smtp" interaction). Messages arrive with the session's polls.
type oobBackend struct {
	session *oob.Session
	mu      sync.Mutex
	byAddr  map[string]bool
	msgs    [][]byte
}

func (b *oobBackend) newAddress(tag string) string {
	if tag == "" {
		tag = randomTag()
	}
	read := 0 // of the address's interactions: each message comes with those before it
	host := b.session.Payload(func(hits []oob.Interaction) bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		news := hits[read:]
		read = len(hits)
		for _, h := range news {
			if strings.EqualFold(h.Protocol, "smtp") && h.RawRequest != "" {
				b.msgs = append(b.msgs, []byte(smtpBody(h.RawRequest)))
			}
		}
		return false // more may be sent to it
	})
	addr := strings.ToLower(tag + "@" + host)
	b.mu.Lock()
	b.byAddr[addr] = true
	b.mu.Unlock()
	return addr
}

// smtpBody is the message in an SMTP interaction's raw request: what
// interactsh recorded of the DATA, which may follow the commands.
func smtpBody(raw string) string {
	if i := strings.Index(raw, "\r\nDATA\r\n"); i >= 0 {
		raw = raw[i+len("\r\nDATA\r\n"):]
	}
	return strings.TrimSuffix(strings.TrimRight(raw, "\r\n"), "\r\n.")
}

func (b *oobBackend) mark(context.Context) (any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.msgs), nil
}

func (b *oobBackend) since(_ context.Context, m any) ([][]byte, error) {
	n, _ := m.(int)
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > len(b.msgs) {
		return nil, nil
	}
	return append([][]byte(nil), b.msgs[n:]...), nil
}

func (b *oobBackend) close() {}
