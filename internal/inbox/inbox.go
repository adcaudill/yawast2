package inbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/oob"
)

// DefaultWait is how long Wait waits for a message.
const DefaultWait = 2 * time.Minute

// pollEvery is how often a mailbox is checked while waiting.
const pollEvery = 2 * time.Second

// ErrNoMail is a wait that ended without a matching message.
var ErrNoMail = errors.New("no matching email arrived")

// Mark is a point in a mailbox: messages after it are new.
type Mark struct {
	v  any
	at time.Time
}

// backend reads a mailbox.
type backend interface {
	// mark returns where the mailbox is now.
	mark(ctx context.Context) (any, error)
	// since returns the raw messages that arrived after mark.
	since(ctx context.Context, mark any) ([][]byte, error)
	close()
}

// Inbox is a mailbox the scan reads.
type Inbox struct {
	b       backend
	address string // the mailbox's own address ("" for an interactsh inbox)
	plus    bool
	wait    time.Duration
	oob     *oobBackend
	mu      sync.Mutex
}

// New returns the inbox the configuration describes. It connects when
// first used. An interactsh inbox (oob: true) needs the scan's OOB session.
func New(cfg *auth.Inbox, session *oob.Session) (*Inbox, error) {
	in := &Inbox{address: cfg.Address, plus: cfg.PlusAddressing(), wait: cfg.Wait}
	if in.wait == 0 {
		in.wait = DefaultWait
	}
	switch {
	case cfg.IMAP != nil:
		in.b = &imapBackend{s: cfg.IMAP}
	case cfg.POP3 != nil:
		in.b = &pop3Backend{s: cfg.POP3}
	case cfg.OOB:
		if session == nil {
			return nil, errors.New("an oob inbox needs --oob")
		}
		in.oob = &oobBackend{session: session, byAddr: map[string]bool{}}
		in.b = in.oob
	default:
		return nil, errors.New("the inbox has no imap, pop3, or oob")
	}
	return in, nil
}

// Close ends the inbox's connections.
func (in *Inbox) Close() { in.b.close() }

// Mark returns the mailbox's position now: Wait counts only what arrives
// after it. Take it before the action that sends the email.
func (in *Inbox) Mark(ctx context.Context) (Mark, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	v, err := in.b.mark(ctx)
	if err != nil {
		return Mark{}, fmt.Errorf("reading the inbox: %w", err)
	}
	return Mark{v: v, at: time.Now()}, nil
}

// Address returns an address that reaches the inbox, unique to tag: the
// mailbox's own address with +tag (plus-addressing), or a new address on
// the interactsh server. Without plus-addressing, the mailbox's address.
func (in *Inbox) Address(tag string) string {
	if in.oob != nil {
		return in.oob.newAddress(tag)
	}
	local, domain, ok := strings.Cut(in.address, "@")
	if !in.plus || !ok {
		return in.address
	}
	if tag == "" {
		tag = randomTag()
	}
	return local + "+" + tag + "@" + domain
}

// Wait returns the first message after mark that match accepts, waiting
// up to the inbox's wait (or until ctx ends). Messages are checked every
// couple of seconds.
func (in *Inbox) Wait(ctx context.Context, mark Mark, match func(*Message) bool) (*Message, error) {
	ctx, cancel := context.WithTimeout(ctx, in.wait)
	defer cancel()
	// Every message since the mark is read each time (a server may list
	// them in any order), and a failed read is tried again: a POP3 server
	// allows one session to a mailbox at a time, so another reader (or
	// another scan) can lock it out for a moment.
	var lastErr error
	defer idle.Wait(ctx, "an email")()
	for {
		in.mu.Lock()
		raws, err := in.b.since(ctx, mark.v)
		in.mu.Unlock()
		if err != nil {
			lastErr = err
		}
		for _, raw := range raws {
			if m, err := Parse(raw); err == nil && match(m) {
				return m, nil
			}
		}
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return nil, fmt.Errorf("%w within %s (reading the inbox: %w)", ErrNoMail, in.wait, lastErr)
			}
			return nil, fmt.Errorf("%w within %s", ErrNoMail, in.wait)
		case <-time.After(pollEvery):
		}
	}
}

// WaitFor is Wait for a message sent to address.
func (in *Inbox) WaitFor(ctx context.Context, mark Mark, address string) (*Message, error) {
	return in.Wait(ctx, mark, func(m *Message) bool { return m.SentTo(address) })
}

// Timeout returns how long Wait waits.
func (in *Inbox) Timeout() time.Duration { return in.wait }

func randomTag() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "yw" + hex.EncodeToString(b)
}
