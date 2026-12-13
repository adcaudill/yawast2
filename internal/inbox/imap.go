package inbox

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"strconv"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/adcaudill/yawast2/internal/auth"
)

// imapBackend reads a mailbox over IMAP: read-only, and fetching bodies
// with BODY.PEEK, so the scan never marks the owner's mail read.
type imapBackend struct {
	s *auth.MailServer
	c *imapclient.Client
}

// imapMark is a mailbox's next UID (and its UIDVALIDITY: when that
// changes, UIDs start over).
type imapMark struct {
	next     imap.UID
	validity uint32
}

func (b *imapBackend) mailbox() string {
	if b.s.Mailbox != "" {
		return b.s.Mailbox
	}
	return "INBOX"
}

func (b *imapBackend) conn() (*imapclient.Client, error) {
	if b.c != nil {
		return b.c, nil
	}
	tlsMode := b.s.TLS
	if tlsMode == "" {
		tlsMode = auth.MailTLSImplicit
	}
	port := b.s.Port
	if port == 0 {
		port = map[string]int{auth.MailTLSImplicit: 993}[tlsMode]
		if port == 0 {
			port = 143
		}
	}
	addr := net.JoinHostPort(b.s.Host, strconv.Itoa(port))
	opts := &imapclient.Options{TLSConfig: &tls.Config{ServerName: b.s.Host, InsecureSkipVerify: b.s.Insecure, MinVersion: tls.VersionTLS12}} //nolint:gosec // insecure only when the operator says so (a lab's own certificate)
	var c *imapclient.Client
	var err error
	switch tlsMode {
	case auth.MailTLSStartTLS:
		c, err = imapclient.DialStartTLS(addr, opts)
	case auth.MailTLSNone:
		c, err = imapclient.DialInsecure(addr, opts)
	default:
		c, err = imapclient.DialTLS(addr, opts)
	}
	if err != nil {
		return nil, fmt.Errorf("connecting to %s: %w", addr, err)
	}
	if err := c.Login(b.s.User, b.s.Password.Value()).Wait(); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("signing in to %s as %s: %w", addr, b.s.User, err)
	}
	b.c = c
	return c, nil
}

// selectBox opens the mailbox read-only (again: a fresh SELECT shows what
// arrived since), reconnecting once if the connection went away.
func (b *imapBackend) selectBox() (*imap.SelectData, error) {
	for attempt := 0; attempt < 2; attempt++ {
		c, err := b.conn()
		if err != nil {
			return nil, err
		}
		data, err := c.Select(b.mailbox(), &imap.SelectOptions{ReadOnly: true}).Wait()
		if err == nil {
			return data, nil
		}
		b.close()
		if attempt == 1 {
			return nil, err
		}
	}
	return nil, nil
}

func (b *imapBackend) mark(context.Context) (any, error) {
	data, err := b.selectBox()
	if err != nil {
		return nil, err
	}
	return imapMark{next: data.UIDNext, validity: data.UIDValidity}, nil
}

func (b *imapBackend) since(_ context.Context, m any) ([][]byte, error) {
	mk, _ := m.(imapMark)
	data, err := b.selectBox()
	if err != nil {
		return nil, err
	}
	from := mk.next
	if data.UIDValidity != mk.validity {
		from = 1 // the mailbox was recreated: everything in it is new
	}
	if data.NumMessages == 0 {
		return nil, nil
	}
	search, err := b.c.UIDSearch(&imap.SearchCriteria{UID: []imap.UIDSet{{imap.UIDRange{Start: from, Stop: 0}}}}, nil).Wait()
	if err != nil {
		return nil, err
	}
	var uids []imap.UID
	for _, u := range search.AllUIDs() {
		if u >= from { // "n:*" holds the last message when n is past it
			uids = append(uids, u)
		}
	}
	if len(uids) == 0 {
		return nil, nil
	}
	section := &imap.FetchItemBodySection{Peek: true}
	msgs, err := b.c.Fetch(imap.UIDSetNum(uids...), &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{section}}).Collect()
	if err != nil {
		return nil, err
	}
	sort.Slice(msgs, func(i, j int) bool { return msgs[i].UID < msgs[j].UID })
	var out [][]byte
	for _, msg := range msgs {
		if body := msg.FindBodySection(section); body != nil {
			out = append(out, body)
		}
	}
	return out, nil
}

func (b *imapBackend) close() {
	if b.c != nil {
		_ = b.c.Logout().Wait()
		_ = b.c.Close()
		b.c = nil
	}
}
