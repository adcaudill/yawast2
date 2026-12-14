package sshx

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// allKex, allCiphers, and allMACs are every algorithm x/crypto/ssh knows,
// insecure ones included: a server offering only old ones still answers.
func algorithms() ssh.Config {
	sup, ins := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	return ssh.Config{
		KeyExchanges: append(slices.Clone(sup.KeyExchanges), ins.KeyExchanges...),
		Ciphers:      append(slices.Clone(sup.Ciphers), ins.Ciphers...),
		MACs:         append(slices.Clone(sup.MACs), ins.MACs...),
	}
}

// errStop ends a handshake once it has what it came for.
var errStop = errors.New("sshx: stop")

// HostKey returns the server's host key for one host key algorithm
// (rsa-sha2-256, ssh-ed25519, ...): the key exchange is run that far, and
// the connection closed.
func HostKey(ctx context.Context, dial Dial, alg string, timeout time.Duration) (ssh.PublicKey, error) {
	c, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	var key ssh.PublicKey
	cfg := &ssh.ClientConfig{
		Config:            algorithms(),
		User:              "yawast",
		ClientVersion:     ClientBanner,
		HostKeyAlgorithms: []string{alg},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			return errStop
		},
		Timeout: timeout,
	}
	_, _, _, err = ssh.NewClientConn(c, c.RemoteAddr().String(), cfg)
	if key != nil {
		return key, nil
	}
	if err == nil {
		err = errors.New("no host key")
	}
	return nil, err
}

// Auth is what the server allows a user to authenticate with, learned
// without sending a credential.
type Auth struct {
	// Methods are those the server asked for: "publickey", "password",
	// "keyboard-interactive" (with its prompts).
	Methods []string
	Prompts []string
	// None says the server let the user in without authenticating at all.
	None bool
	// Banner is the message the server shows before authentication.
	Banner string
}

// Methods learns how the server lets user authenticate. Each method's
// callback records that the server asked for it and stops there: no
// password, answer, or key is ever sent. Two connections: one for public
// key and password, one for keyboard-interactive (whose callback ends the
// attempt).
func Methods(ctx context.Context, dial Dial, user string, timeout time.Duration) (*Auth, error) {
	a := &Auth{}
	try := func(methods ...ssh.AuthMethod) error {
		c, err := dial(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(timeout))
		stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
		defer stop()
		cfg := &ssh.ClientConfig{
			Config:          algorithms(),
			User:            user,
			ClientVersion:   ClientBanner,
			Auth:            methods,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // the key isn't trusted for anything: no credential is sent
			BannerCallback:  func(m string) error { a.Banner = strings.TrimSpace(m); return nil },
			Timeout:         timeout,
		}
		conn, chans, reqs, err := ssh.NewClientConn(c, c.RemoteAddr().String(), cfg)
		if err == nil {
			// In without a credential: close at once, run nothing.
			a.None = true
			go ssh.DiscardRequests(reqs)
			go func() {
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "")
				}
			}()
			_ = conn.Close()
		}
		return nil
	}
	add := func(m string) {
		if !slices.Contains(a.Methods, m) {
			a.Methods = append(a.Methods, m)
		}
	}
	err := try(
		ssh.PublicKeysCallback(func() ([]ssh.Signer, error) { add("publickey"); return nil, nil }),
		ssh.PasswordCallback(func() (string, error) { add("password"); return "", errStop }),
	)
	if err != nil {
		return nil, err
	}
	if !a.None {
		_ = try(ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			add("keyboard-interactive")
			a.Prompts = append(a.Prompts, questions...)
			return nil, errStop
		}))
	}
	slices.Sort(a.Methods)
	return a, nil
}
