package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// oauthToken is an access token from a token endpoint.
type oauthToken struct {
	access  string
	expires time.Duration // 0: the server didn't say
	issued  time.Time
}

// renewAt is when to fetch the token's successor: shortly before it
// expires (a minute, or a fifth of its life if that's less), so requests
// rarely meet an expired one. Zero when the server gave no lifetime: the
// token is replaced when a request shows it lost.
func (t oauthToken) renewAt() time.Time {
	if t.expires <= 0 {
		return time.Time{}
	}
	ahead := min(time.Minute, t.expires/5)
	return t.issued.Add(max(t.expires-ahead, time.Second))
}

// clientAuthWorked remembers, per account, the client authentication the
// token endpoint accepted when client-auth isn't given, so renewals don't
// try basic again first.
var clientAuthWorked sync.Map // *auth.OAuth2 → string

// oauthError is a token endpoint's error response (RFC 6749 section 5.2).
type oauthError struct {
	status     int
	code, desc string
}

func (e *oauthError) Error() string {
	msg := fmt.Sprintf("the token endpoint refused the request (%d", e.status)
	if e.code != "" {
		msg += " " + e.code
	}
	msg += ")"
	if e.desc != "" {
		msg += ": " + e.desc
	}
	return msg
}

// fetchToken gets an access token with the client credentials grant. With
// no client-auth given, it tries HTTP Basic (which every server must
// accept), then the client's credentials in the form if the server says
// the client is invalid (some accept only that).
func fetchToken(ctx context.Context, env *engine.Env, o *auth.OAuth2) (oauthToken, error) {
	how := o.ClientAuth
	if how == "" {
		if v, ok := clientAuthWorked.Load(o); ok {
			how = v.(string)
		}
	}
	if how != "" {
		return requestToken(ctx, env, o, how)
	}
	tok, err := requestToken(ctx, env, o, auth.ClientAuthBasic)
	var oe *oauthError
	if errors.As(err, &oe) && (oe.code == "invalid_client" || oe.code == "unauthorized_client" || oe.status == http.StatusUnauthorized) {
		if tok, err2 := requestToken(ctx, env, o, auth.ClientAuthBody); err2 == nil {
			clientAuthWorked.Store(o, auth.ClientAuthBody)
			return tok, nil
		}
	}
	if err == nil {
		clientAuthWorked.Store(o, auth.ClientAuthBasic)
	}
	return tok, err
}

// maxTokenResponse bounds the token endpoint's response.
const maxTokenResponse = 64 << 10

func requestToken(ctx context.Context, env *engine.Env, o *auth.OAuth2, how string) (oauthToken, error) {
	form := url.Values{"grant_type": {"client_credentials"}}
	if len(o.Scope) > 0 {
		form.Set("scope", o.Scope.String())
	}
	if o.Audience != "" {
		form.Set("audience", o.Audience)
	}
	for k, v := range o.Params {
		form.Set(k, v)
	}
	if how == auth.ClientAuthBody {
		form.Set("client_id", o.ClientID)
		form.Set("client_secret", o.ClientSecret.Value())
	}
	// Neither the scan's session nor --cookie and --header go to the
	// token endpoint: only what the grant needs.
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodPost, o.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthToken{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if how == auth.ClientAuthBasic {
		// RFC 6749 section 2.3.1: each form-encoded, then Basic.
		req.SetBasicAuth(url.QueryEscape(o.ClientID), url.QueryEscape(o.ClientSecret.Value()))
	}
	issued := time.Now()
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return oauthToken{}, fmt.Errorf("requesting a token from %s: %w", o.TokenURL, err)
	}
	var body struct {
		AccessToken string          `json:"access_token"`
		TokenType   string          `json:"token_type"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		Error       string          `json:"error"`
		Description string          `json:"error_description"`
	}
	raw := ex.Body
	if len(raw) > maxTokenResponse {
		raw = raw[:maxTokenResponse]
	}
	jsonErr := json.Unmarshal(raw, &body)
	if ex.Response.StatusCode != http.StatusOK {
		return oauthToken{}, &oauthError{status: ex.Response.StatusCode, code: body.Error, desc: truncate(body.Description, 200)}
	}
	switch {
	case jsonErr != nil:
		return oauthToken{}, fmt.Errorf("the token endpoint's answer isn't JSON (%s)", ex.Response.Header.Get("Content-Type"))
	case body.AccessToken == "":
		return oauthToken{}, errors.New("the token endpoint's answer has no access_token")
	case body.TokenType != "" && !strings.EqualFold(body.TokenType, "bearer"):
		return oauthToken{}, fmt.Errorf("the token endpoint issued a %s token; only bearer tokens are supported", body.TokenType)
	}
	return oauthToken{access: body.AccessToken, expires: expiresIn(body.ExpiresIn), issued: issued}, nil
}

// expiresIn reads expires_in, a number of seconds (some servers send it as
// a string).
func expiresIn(raw json.RawMessage) time.Duration {
	s := strings.Trim(string(raw), `"`)
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n * float64(time.Second))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// plaintextTokenURL reports a token endpoint reached without TLS on
// another machine: the client secret crosses the network readable.
func plaintextTokenURL(o *auth.OAuth2) bool {
	u, err := url.Parse(o.TokenURL)
	if err != nil || u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return !strings.EqualFold(host, "localhost")
}
