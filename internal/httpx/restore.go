package httpx

import (
	"context"
	"net/http"
)

// A request that edits a record (a payload in a profile's or settings'
// form) can carry how to put the record back: the client sends that once
// the request is answered, unless the site refused it (a 4xx: nothing was
// stored). A server error may come after the value was stored.

type restoreKey struct{}

type restoringKey struct{}

// WithRestore returns ctx carrying build, which makes the request that puts
// back what a request sent with ctx changes.
func WithRestore(ctx context.Context, build func(context.Context) (*http.Request, error)) context.Context {
	return context.WithValue(ctx, restoreKey{}, build)
}

func (c *Client) restoreAfter(ctx context.Context, ex *Exchange) {
	build, ok := ctx.Value(restoreKey{}).(func(context.Context) (*http.Request, error))
	if !ok || build == nil || ctx.Value(restoringKey{}) != nil {
		return
	}
	if st := ex.Response.StatusCode; st >= 400 && st < 500 {
		return
	}
	req, err := build(context.WithValue(ctx, restoringKey{}, true))
	if err != nil {
		return
	}
	_, _ = c.Do(req)
}
