package auth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
)

// RegisterPasskey adds a passkey to the scan's account, for yawast auth
// passkey register: signed in (auth.login), it opens Page, the site's page
// for adding passkeys, presses its "add a passkey" control (naming the
// passkey Name, if the site asks), and keeps the passkey Chrome's virtual
// authenticator creates. It isn't registered: only that command runs it.
type RegisterPasskey struct {
	Page string
	Name string
	// Done receives the passkey, or why there is none.
	Done func(*auth.PasskeyKey, error)
}

func (RegisterPasskey) Meta() engine.Meta {
	return engine.Meta{
		ID:            "auth.passkey-register",
		Name:          "Register a passkey",
		Description:   "Signs in, and adds a passkey to the account on the site's own page for it (yawast auth passkey register).",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Passive,
		Tags:          []string{"auth", "browser"},
	}
}

// passkeyWait is how long registration waits for the site to create the
// passkey once its control is pressed.
const passkeyWait = 20 * time.Second

func (r RegisterPasskey) Run(ctx context.Context, env *engine.Env) error {
	key, err := r.register(ctx, env)
	r.Done(key, err)
	return nil
}

func (r RegisterPasskey) register(ctx context.Context, env *engine.Env) (*auth.PasskeyKey, error) {
	if _, ok := engine.Get(env.KB, facts.Session); !ok {
		return nil, errors.New("signing in failed (see auth.login's note)")
	}
	page, err := env.Target.Parse(r.Page)
	if err != nil {
		return nil, err
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil, errors.New("registering a passkey needs Chrome or Chromium (set --browser)")
	}
	tab, err := pool.NewTab(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tab.Close()
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	if err := tab.AddAuthenticator(nil); err != nil {
		return nil, err
	}
	if err := tab.Navigate(ctx, page.String()); err != nil {
		return nil, err
	}
	created, err := tab.AddPasskeyOnPage(ctx, r.Name, passkeyWait)
	if err != nil {
		return nil, errors.New("no control to add a passkey on " + page.String() + " (give the page where the account adds passkeys or security keys)")
	}
	if len(created) == 0 {
		return nil, errors.New("pressing " + page.String() + "'s control to add a passkey didn't create one")
	}
	c := created[len(created)-1]
	user := c.UserName
	if user == "" {
		user = env.Settings.Auth.Primary().User()
	}
	return &auth.PasskeyKey{RPID: c.RpID, CredentialID: c.CredentialID, PrivateKey: c.PrivateKey, UserHandle: c.UserHandle, UserName: user}, nil
}
