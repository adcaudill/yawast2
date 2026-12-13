package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
)

// Passkey is a WebAuthn credential for the virtual authenticator.
type Passkey struct {
	RPID         string
	CredentialID []byte
	PrivateKey   []byte // PKCS#8, ECDSA P-256
	UserHandle   []byte
	UserName     string
}

// passkeyState is a tab's virtual authenticator and what it did.
type passkeyState struct {
	id       webauthn.AuthenticatorID
	asserted int                    // sign-ins it answered
	added    []*webauthn.Credential // credentials it created (registration)
}

// AddAuthenticator gives the tab Chrome's virtual authenticator: a
// platform authenticator (as a phone or laptop's) with resident keys and
// user verification, which answers the page's WebAuthn requests at once,
// as a person approving each would. With key, it holds that passkey;
// without, it holds none, and creates one when a page registers one.
//
// The passkey's signature counter starts at the current time in seconds:
// each scan's starts above the last's, as sites that check for a cloned
// authenticator want.
func (t *Tab) AddAuthenticator(key *Passkey) error {
	if _, err := chromedp.Call(t.ctx, webauthn.Enable, webauthn.EnableParams{}); err != nil {
		return fmt.Errorf("enabling WebAuthn: %w", err)
	}
	res, err := chromedp.Call(t.ctx, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{
		Options: &webauthn.VirtualAuthenticatorOptions{
			Protocol: webauthn.AuthenticatorProtocolCtap2, Ctap2version: webauthn.Ctap2versionCtap21,
			Transport: webauthn.AuthenticatorTransportInternal, HasResidentKey: true, HasUserVerification: true,
			IsUserVerified: true, AutomaticPresenceSimulation: true,
		}})
	if err != nil {
		return fmt.Errorf("adding a virtual authenticator: %w", err)
	}
	id := res.AuthenticatorID
	t.mu.Lock()
	t.passkey = &passkeyState{id: id}
	t.mu.Unlock()
	if key == nil {
		return nil
	}
	cred := addCredential{CredentialID: key.CredentialID, IsResidentCredential: true, RpID: key.RPID,
		PrivateKey: key.PrivateKey, UserHandle: key.UserHandle, UserName: key.UserName,
		SignCount: float64(time.Now().Unix())}
	if _, err := chromedp.Call(t.ctx, addCredentialCmd, addCredentialParams{AuthenticatorID: id, Credential: cred}); err != nil {
		return fmt.Errorf("adding the passkey: %w", err)
	}
	return nil
}

// addCredential is WebAuthn.addCredential's credential with only the fields
// every Chrome that has the domain accepts: cdproto's own sends the newer
// CMTG fields, which older Chromes refuse ("CMTG is not supported by this
// authenticator").
type addCredential struct {
	CredentialID         []byte  `json:"credentialId"`
	IsResidentCredential bool    `json:"isResidentCredential"`
	RpID                 string  `json:"rpId"`
	PrivateKey           []byte  `json:"privateKey"`
	UserHandle           []byte  `json:"userHandle,omitempty"`
	SignCount            float64 `json:"signCount"`
	UserName             string  `json:"userName,omitempty"`
}

type addCredentialParams struct {
	AuthenticatorID webauthn.AuthenticatorID `json:"authenticatorId"`
	Credential      addCredential            `json:"credential"`
}

var addCredentialCmd = cdp.Command[addCredentialParams, cdp.Empty]{Method: webauthn.CommandAddCredential}

// passkeyEvent records what the tab's authenticator did.
func (t *Tab) passkeyEvent(ev any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.passkey == nil {
		return
	}
	switch e := ev.(type) {
	case *webauthn.EventCredentialAsserted:
		if e.AuthenticatorID == t.passkey.id {
			t.passkey.asserted++
		}
	case *webauthn.EventCredentialAdded:
		if e.AuthenticatorID == t.passkey.id && e.Credential != nil {
			t.passkey.added = append(t.passkey.added, e.Credential)
		}
	}
}

// PasskeyUsed returns how many times the tab's authenticator answered a
// sign-in with its passkey.
func (t *Tab) PasskeyUsed() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.passkey == nil {
		return 0
	}
	return t.passkey.asserted
}

// PasskeysCreated returns the credentials the tab's authenticator created
// (a page registered a passkey), with their private keys.
func (t *Tab) PasskeysCreated() []*webauthn.Credential {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.passkey == nil {
		return nil
	}
	return append([]*webauthn.Credential(nil), t.passkey.added...)
}

// findPasskeyButtonJS marks a visible control that signs in with a passkey
// (register false), or adds one to the account (register true), by its
// text, label, or value.
//
//nolint:gosec // a script that finds a passkey button, not a credential
const findPasskeyButtonJS = `((register) => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  document.querySelectorAll('[data-yawast=passkey]').forEach(e => e.removeAttribute('data-yawast'));
  const key = /pass ?key|security key|webauthn|face id|touch id|fingerprint|windows hello/i;
  const adds = /\b(add|register|create|new|set ?up|enroll)\b/i;
  const not = /\b(remove|delete|manage|rename|learn|what|help)\b/i;
  const controls = Array.from(document.querySelectorAll('button, a, [role=button], input[type=submit], input[type=button]')).filter(vis);
  const text = e => ((e.textContent || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.value || '') + ' ' + (e.getAttribute('title') || '')).trim();
  const pick = controls.find(e => key.test(text(e)) && !not.test(text(e)) && (register ? adds.test(text(e)) : !adds.test(text(e))));
  if (!pick) return false;
  pick.setAttribute('data-yawast', 'passkey');
  return true;
})`

// ErrNoPasskeyButton reports a page without a passkey control.
var ErrNoPasskeyButton = errors.New("browser: no passkey control on the page")

// ClickPasskey presses the page's "sign in with a passkey" control, waits
// for the page to settle, and returns what it did, as SubmitLogin does
// (the authenticator answers the page's request; PasskeyUsed says whether
// it did).
func (t *Tab) ClickPasskey(ctx context.Context) (*LoginAttempt, error) {
	found, err := Evaluate[bool](t, findPasskeyButtonJS+"(false)")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrNoPasskeyButton
	}
	first, _ := Evaluate[string](t, "location.href")
	t.Requests()
	if err := t.press(ctx); err != nil {
		return nil, err
	}
	a := &LoginAttempt{Requests: t.Requests(), Steps: 1, Filled: []string{first}}
	t.observeEnd(a)
	return a, nil
}

// press clicks the marked passkey control from the page's own script (a
// dialog over it can't swallow the click) and waits for the page.
func (t *Tab) press(ctx context.Context) error {
	t.mu.Lock()
	t.captureDocuments = true
	t.last = time.Now()
	t.mu.Unlock()
	defer func() { t.mu.Lock(); t.captureDocuments = false; t.mu.Unlock() }()
	if t.pool.cfg.Account != nil {
		if err := t.pool.cfg.Account(ctx); err != nil {
			return err
		}
	}
	if _, err := Evaluate[bool](t, `(() => { const b = document.querySelector('[data-yawast=passkey]'); if (b) b.click(); return !!b; })()`); err != nil {
		return err
	}
	t.mu.Lock()
	t.last = time.Now()
	t.mu.Unlock()
	t.Settle(ctx)
	return nil
}

// fillNicknameJS gives a passkey's name field (asked for before or after
// adding one), if the page shows an empty one, a name.
const fillNicknameJS = `((name) => {
  const vis = e => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
  const empty = root => Array.from(root.querySelectorAll('input')).filter(e => vis(e) && !e.value &&
    ['text', ''].includes((e.getAttribute('type') || '').toLowerCase()));
  // The field beside the add control (its form, or the nearest element
  // holding one), not another form's on the same page (Gitea's security
  // page has an OpenID URI field too).
  let f = null;
  for (let el = document.querySelector('[data-yawast=passkey]'); el && !f; el = el.parentElement) f = empty(el)[0] || null;
  if (!f) {
    const named = empty(document).filter(e => /name|nick|label|title|key/i.test((e.name || '') + ' ' + (e.id || '') + ' ' + (e.placeholder || '')));
    f = named[0] || null;
  }
  if (!f) return false;
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  set.call(f, name);
  f.dispatchEvent(new Event('input', {bubbles: true}));
  f.dispatchEvent(new Event('change', {bubbles: true}));
  return true;
})`

// AddPasskeyOnPage presses the page's "add a passkey" control (filling in
// a name for it first, if the page asks for one), and waits up to wait for
// the authenticator to create a passkey; it returns those it created.
func (t *Tab) AddPasskeyOnPage(ctx context.Context, name string, wait time.Duration) ([]*webauthn.Credential, error) {
	found, err := Evaluate[bool](t, findPasskeyButtonJS+"(true)")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrNoPasskeyButton
	}
	nameJSON, _ := json.Marshal(name)
	_, _ = Evaluate[bool](t, fillNicknameJS+"("+string(nameJSON)+")")
	if err := t.press(ctx); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for len(t.PasskeysCreated()) == 0 && time.Now().Before(deadline) && ctx.Err() == nil {
		// A name asked for after pressing (a dialog), then confirmed.
		if ok, _ := Evaluate[bool](t, fillNicknameJS+"("+string(nameJSON)+")"); ok {
			_, _ = Evaluate[bool](t, `(() => { const b = Array.from(document.querySelectorAll('button, input[type=submit]')).find(e => (e.offsetWidth || e.offsetHeight) && /save|add|ok|continue|confirm|next|create|register/i.test((e.textContent || '') + ' ' + (e.value || ''))); if (b) b.click(); return !!b; })()`)
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Settle(ctx)
	return t.PasskeysCreated(), nil
}

// HasPasskeyButton reports whether the page has a control that signs in
// with a passkey.
func (t *Tab) HasPasskeyButton() bool {
	found, err := Evaluate[bool](t, findPasskeyButtonJS+"(false)")
	return err == nil && found
}

// Attempt describes the page the tab is on now, as an attempt that ended
// there: for a sign-in the page did by itself (a passkey asked for as it
// loaded).
func (t *Tab) Attempt() *LoginAttempt {
	here, _ := Evaluate[string](t, "location.href")
	a := &LoginAttempt{Requests: t.Requests(), Steps: 1, Filled: []string{here}}
	t.observeEnd(a)
	return a
}

// Then adds a later step's attempt to a: its requests and pages, and the
// page it ended on.
func (a *LoginAttempt) Then(b *LoginAttempt) {
	a.Requests = append(a.Requests, b.Requests...)
	a.Filled = append(a.Filled, b.Filled...)
	a.Steps += b.Steps
	a.PasswordGone, a.SignInShown, a.AskedAgain, a.CodeAsked, a.KeyAsked, a.Location = b.PasswordGone, b.SignInShown, b.AskedAgain, b.CodeAsked, b.KeyAsked, b.Location
}

// watchWebAuthnJS counts, on each page, its requests for a passkey that
// ask outright (not autofill's quiet conditional request, which sign-in
// pages make as they load).
const watchWebAuthnJS = `(() => {
  if (!window.navigator || !navigator.credentials || !navigator.credentials.get) return;
  const get = navigator.credentials.get.bind(navigator.credentials);
  navigator.credentials.get = function (o) {
    if (o && o.publicKey && o.mediation !== 'conditional') window.__yawastKeyAsked = (window.__yawastKeyAsked || 0) + 1;
    return get(o);
  };
})()`

// WatchWebAuthn has the tab note, on every page it loads from now, whether
// the page asks for a passkey (see LoginAttempt.KeyAsked).
func (t *Tab) WatchWebAuthn() error {
	_, err := chromedp.Call(t.ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: watchWebAuthnJS})
	if err == nil {
		t.mu.Lock()
		t.watchingKeys = true
		t.mu.Unlock()
	}
	return err
}

// keyAsked reports whether the current page asked for a passkey that the
// tab's authenticator didn't give.
func (t *Tab) keyAsked() bool {
	t.mu.Lock()
	watching := t.watchingKeys
	t.mu.Unlock()
	if !watching {
		return false
	}
	asked, err := Evaluate[bool](t, "!!window.__yawastKeyAsked")
	return err == nil && asked && t.PasskeyUsed() == 0
}
