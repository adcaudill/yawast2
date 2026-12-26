package httpx

import (
	"context"
	"sync"
)

type besideKey struct{}

// Beside returns ctx for a test that goes on beside others: its requests
// wait while one of those times the target (Quiet).
func (c *Client) Beside(ctx context.Context) context.Context {
	return context.WithValue(ctx, besideKey{}, &c.beside)
}

// Quiet waits for the requests of the tests beside ctx's (Beside) to be
// answered, and holds further ones until the function it returns is called.
// What the target takes to answer the requests sent with the context
// returned is then theirs: tests beside them keep a database busy, and
// hide a delay that's work, or look like one.
func Quiet(ctx context.Context) (context.Context, func()) {
	mu, _ := ctx.Value(besideKey{}).(*sync.RWMutex)
	if mu == nil {
		return ctx, func() {}
	}
	mu.Lock()
	return context.WithValue(ctx, besideKey{}, (*sync.RWMutex)(nil)), sync.OnceFunc(mu.Unlock)
}

// besideOthers is held by a request while the target answers it.
func besideOthers(ctx context.Context) (done func()) {
	mu, _ := ctx.Value(besideKey{}).(*sync.RWMutex)
	if mu == nil {
		return func() {}
	}
	mu.RLock()
	return sync.OnceFunc(mu.RUnlock)
}
