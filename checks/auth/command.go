package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
)

// maxCommandOutput bounds what a token command's output is read of.
const maxCommandOutput = 64 << 10

// runTokenCommand runs the account's token command and reads the token
// from its output: the whole of it, trimmed, or a JSON object's
// access_token, accessToken, or token (with expires_in, in seconds). Its
// standard error is discarded: it may hold secrets, and a failure is
// reported only by how the program ended.
func runTokenCommand(ctx context.Context, c *auth.Command) (oauthToken, error) {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = auth.DefaultCommandTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Run[0], c.Run[1:]...) //nolint:gosec // the operator's own command, from their configuration
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, n: maxCommandOutput}
	cmd.Stderr = io.Discard
	issued := time.Now()
	name := c.Run[0]
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		switch {
		case ctx.Err() == context.DeadlineExceeded:
			return oauthToken{}, fmt.Errorf("the token command %s didn't finish within %s", name, timeout)
		case errors.As(err, &exit):
			return oauthToken{}, fmt.Errorf("the token command %s failed (exit status %d)", name, exit.ExitCode())
		case errors.Is(err, exec.ErrNotFound):
			return oauthToken{}, fmt.Errorf("the token command %s wasn't found", name)
		}
		return oauthToken{}, fmt.Errorf("the token command %s couldn't run (%w)", name, err)
	}
	tok := oauthToken{issued: issued, access: strings.TrimSpace(out.String())}
	if strings.HasPrefix(tok.access, "{") {
		var v struct {
			AccessToken  string          `json:"access_token"`
			AccessToken2 string          `json:"accessToken"`
			Token        string          `json:"token"`
			ExpiresIn    json.RawMessage `json:"expires_in"`
		}
		if err := json.Unmarshal([]byte(tok.access), &v); err != nil {
			return oauthToken{}, fmt.Errorf("the token command %s printed JSON that doesn't parse", name)
		}
		tok.access = firstNonEmpty(v.AccessToken, v.AccessToken2, v.Token)
		tok.expires = expiresIn(v.ExpiresIn)
		if tok.access == "" {
			return oauthToken{}, fmt.Errorf("the token command %s printed JSON without access_token, accessToken, or token", name)
		}
	}
	switch {
	case tok.access == "":
		return oauthToken{}, fmt.Errorf("the token command %s printed nothing", name)
	case strings.ContainsAny(tok.access, "\r\n"):
		return oauthToken{}, fmt.Errorf("the token command %s printed more than one line", name)
	}
	return tok, nil
}

// commandRenewAt is when to run the command again: as Every says, or
// before the expiry its output gave, whichever is sooner.
func commandRenewAt(c *auth.Command, tok oauthToken) time.Time {
	at := tok.renewAt()
	if c.Every > 0 {
		if every := tok.issued.Add(c.Every); at.IsZero() || every.Before(at) {
			at = every
		}
	}
	return at
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// limitedWriter keeps the first n bytes written, and discards the rest.
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(len(p), l.n)
		if _, err := l.w.Write(p[:k]); err != nil {
			return 0, err
		}
		l.n -= k
	}
	return len(p), nil
}
