package auth

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/totp"
)

// usedSteps remembers, per authenticator secret, the last time step whose
// code was entered: sites refuse a code used once (RFC 6238 section 5.2),
// so signing in again within the same step waits for the next.
var (
	usedMu    sync.Mutex
	usedSteps = map[[32]byte]int64{}
)

// codeMargin is how close to its step's end a code is too stale to enter:
// it could expire between typing it and the server checking it.
const codeMargin = 3 * time.Second

// currentCode returns a code no sign-in has entered yet, waiting for the
// next time step when this one's code was used or is about to expire.
func currentCode(ctx context.Context, k totp.Key) (string, error) {
	id := keyID(k)
	for {
		now := totp.Now()
		step := k.Step(now)
		usedMu.Lock()
		used := usedSteps[id] >= step
		if !used && k.StepEnds(step).Sub(now) > codeMargin {
			usedSteps[id] = step
			usedMu.Unlock()
			return k.Code(step), nil
		}
		usedMu.Unlock()
		if err := totp.Sleep(ctx, k.StepEnds(step).Sub(totp.Now())+100*time.Millisecond); err != nil {
			return "", err
		}
	}
}

// waitUnused waits until the current time step's code is one no sign-in has
// entered, without taking it: a code asked for later comes at once.
func waitUnused(ctx context.Context, k totp.Key) error {
	for {
		step := k.Step(totp.Now())
		usedMu.Lock()
		used := usedSteps[keyID(k)] >= step
		usedMu.Unlock()
		if !used {
			return nil
		}
		if err := totp.Sleep(ctx, k.StepEnds(step).Sub(totp.Now())+100*time.Millisecond); err != nil {
			return err
		}
	}
}

// keyID identifies an authenticator secret in usedSteps.
func keyID(k totp.Key) [32]byte { return sha256.Sum256(k.Secret) }
