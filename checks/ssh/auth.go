package ssh

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/sshx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Auth{}) }

const (
	ruleAuthPassword = "ssh.auth.password" //nolint:gosec // a rule ID, not a credential
	ruleAuthNone     = "ssh.auth.none"
)

// Auth learns how the server lets a user authenticate, for a user name of
// its own: the methods it asks for, without sending a password, an answer,
// or a key; and whether it lets the user in without any.
type Auth struct{}

func (Auth) Meta() engine.Meta {
	return engine.Meta{
		ID:   "ssh.auth",
		Name: "SSH authentication methods",
		Description: "Learns the authentication methods the server offers (public key, password, keyboard-interactive) " +
			"without sending a credential, and reports password sign-in and sign-in without any.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		// After the host keys: OpenSSH 9.8 and later penalize an address
		// that asks about a user who doesn't exist, dropping its next
		// connections for a while.
		After:    []string{"ssh.hostkeys"},
		Tags:     []string{"ssh"},
		Rules:    []string{ruleAuthPassword, ruleAuthNone},
		Observes: []string{"ssh.auth"},
	}
}

func (Auth) Run(ctx context.Context, env *engine.Env) error {
	if s, ok := engine.Get(env.KB, serverFact); !ok || s.Kex == nil {
		return nil
	}
	user := "yawast-" + inject.Letters(8)
	a, err := sshx.Methods(ctx, dialer(env), user, timeout)
	if err != nil {
		env.Note("authentication methods not read: " + err.Error())
		return nil
	}
	engine.Set(env.KB, authFact, a)
	data := map[string]string{"methods": strings.Join(a.Methods, ", "), "user": user}
	if a.Banner != "" {
		data["banner"] = a.Banner
	}
	if len(a.Prompts) > 0 {
		data["prompts"] = strings.Join(a.Prompts, " / ")
	}
	env.Observe(finding.Observation{Kind: "ssh.auth", Subject: addr(env), Items: a.Methods, Data: data})
	if a.None {
		emit(env, ruleAuthNone, finding.ConfidenceCertain, "", user, map[string]string{"user": user,
			"how": "a user name of yawast's own was let in without a password, key, or answer (the session was closed at once)"})
		return nil
	}
	var pw []string
	if slices.Contains(a.Methods, "password") {
		pw = append(pw, "password")
	}
	// Keyboard-interactive asking only for a one-time code is a second
	// factor, not a password.
	if slices.Contains(a.Methods, "keyboard-interactive") && !otpOnly(a.Prompts) {
		pw = append(pw, "keyboard-interactive")
	}
	if len(pw) > 0 {
		emit(env, ruleAuthPassword, finding.ConfidenceFirm, "", strings.Join(pw, ", "), map[string]string{
			"methods": strings.Join(a.Methods, ", "),
			"how":     "the server asked for " + strings.Join(pw, " and ") + " (nothing was sent): passwords can be guessed against it"})
	}
	return nil
}

var (
	otpPrompt      = regexp.MustCompile(`(?i)verification|one[- ]time|\botp\b|token|authenticator|\bcode\b|duo|passcode`)
	passwordPrompt = regexp.MustCompile(`(?i)password`)
)

// otpOnly reports keyboard-interactive prompts that ask only for one-time
// codes (and some prompt was seen).
func otpOnly(prompts []string) bool {
	if len(prompts) == 0 {
		return false
	}
	for _, p := range prompts {
		if passwordPrompt.MatchString(p) || !otpPrompt.MatchString(p) {
			return false
		}
	}
	return true
}
