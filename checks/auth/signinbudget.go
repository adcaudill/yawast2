package auth

import (
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
)

// signinBudgetKey holds the scan's failed sign-ins by username, across the
// checks that submit sign-in forms with guessed passwords (user
// enumeration, default credentials): together they stay under the common
// lockout limit for any one account.
var signinBudgetKey = engine.NewKey[*signinBudget]("auth.signin-budget")

// signinBudget counts the sign-ins submitted for each username.
type signinBudget struct {
	mu   sync.Mutex
	used map[string]int
}

// guessBudget returns the scan's shared budget.
func guessBudget(env *engine.Env) *signinBudget {
	return engine.GetOrInit(env.KB, signinBudgetKey, func() *signinBudget { return &signinBudget{used: map[string]int{}} })
}

// left is how many more sign-ins username may be sent.
func (s *signinBudget) left(username string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maxAttempts - s.used[username]
}

// take counts one sign-in for username, if its budget allows.
func (s *signinBudget) take(username string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[username] >= maxAttempts {
		return false
	}
	s.used[username]++
	return true
}

// takeAbove counts one sign-in for username if, after it, at least
// reserve remain: a check that guesses less keeps the rest for one that
// needs several (user enumeration's timing samples).
func (s *signinBudget) takeAbove(username string, reserve int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[username] >= maxAttempts-reserve {
		return false
	}
	s.used[username]++
	return true
}
