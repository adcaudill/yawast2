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
		now := time.Now()
		step := k.Step(now)
		usedMu.Lock()
		used := usedSteps[id] >= step
		if !used && k.StepEnds(step).Sub(now) > codeMargin {
			usedSteps[id] = step
			usedMu.Unlock()
			return k.Code(step), nil
		}
		usedMu.Unlock()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Until(k.StepEnds(step)) + 100*time.Millisecond):
		}
	}
}

// keyID identifies an authenticator secret in usedSteps.
func keyID(k totp.Key) [32]byte { return sha256.Sum256(k.Secret) }
