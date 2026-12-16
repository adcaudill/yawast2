package tlsprobe

import (
	"bytes"
	"context"
	"errors"
)

// ticketKeyNameLen is the length of the key name that starts a session
// ticket in the format RFC 5077 recommends (key_name, IV, encrypted state,
// MAC), which OpenSSL, BoringSSL, nginx, Apache, and Go use for TLS 1.2
// and TLS 1.3 tickets alike.
const ticketKeyNameLen = 16

// TicketKeyName returns the key name a session ticket starts with: the
// name of the server's ticket encryption key. Tickets too short for the
// format (16 bytes of name, 16 of IV, some state, a 32-byte MAC) have none.
func TicketKeyName(t []byte) []byte {
	if len(t) < ticketKeyNameLen+16+1+32 {
		return nil
	}
	return t[:ticketKeyNameLen]
}

// TicketKey is what two back-to-back sessions' tickets show of the
// server's ticket encryption key.
type TicketKey struct {
	Name     []byte // the key name, when both tickets share one
	Version  uint16 // the version the tickets came with
	Lifetime uint32 // the tickets' lifetime hint, seconds
	// Varies is set when the two tickets' first 16 bytes differ: a server
	// that rotates per ticket, or whose tickets aren't in the RFC 5077
	// format (opaque IDs), so the key can't be followed.
	Varies bool
}

// errNoTicket reports a server that issued no session ticket.
var errNoTicket = errors.New("tlsprobe: no session ticket")

// TicketKey takes a session ticket from two handshakes, TLS 1.2 when the
// server offers it with tickets, else TLS 1.3, and compares their key
// names. It returns errNoTicket (see IsNoTicket) when the server issues
// none.
func (p *Prober) TicketKey(ctx context.Context, res *Result) (*TicketKey, error) {
	if res.Supports(TLS12) {
		var names [][]byte
		k := &TicketKey{Version: TLS12}
		for range 2 {
			sess, err := p.Handshake12(ctx, Hello{Version: TLS12, EMS: true, SessionTicket: true})
			if err != nil {
				return nil, err
			}
			sess.Close()
			if sess.Ticket == nil {
				break
			}
			names = append(names, TicketKeyName(sess.Ticket))
			k.Lifetime = sess.TicketLifetime
		}
		if len(names) == 2 {
			return k.compare(names), nil
		}
	}
	if res.Supports(TLS13) {
		var names [][]byte
		k := &TicketKey{Version: TLS13}
		for range 2 {
			sess, err := p.Handshake13(ctx, Hello{}, nil)
			if err != nil {
				return nil, err
			}
			sess.ReadTickets()
			sess.Close()
			if len(sess.Tickets) == 0 {
				break
			}
			names = append(names, TicketKeyName(sess.Tickets[0].Ticket))
			k.Lifetime = sess.Tickets[0].Lifetime
		}
		if len(names) == 2 {
			return k.compare(names), nil
		}
	}
	return nil, errNoTicket
}

func (k *TicketKey) compare(names [][]byte) *TicketKey {
	if names[0] != nil && bytes.Equal(names[0], names[1]) {
		k.Name = names[0]
	} else {
		k.Varies = true
	}
	return k
}

// IsNoTicket reports the error TicketKey returns for a server that issues
// no session ticket.
func IsNoTicket(err error) bool { return errors.Is(err, errNoTicket) }
