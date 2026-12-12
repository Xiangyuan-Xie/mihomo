package contextutils

import (
	"context"
	"errors"
)

type urlTestKey struct{}

// ErrTestRequiresLogin is a skipped measurement, not a failed health check.
var ErrTestRequiresLogin = errors.New("URL test skipped: interactive login required")

func WithURLTest(ctx context.Context) context.Context {
	return context.WithValue(ctx, urlTestKey{}, true)
}

func IsURLTest(ctx context.Context) bool {
	return ctx.Value(urlTestKey{}) == true
}
