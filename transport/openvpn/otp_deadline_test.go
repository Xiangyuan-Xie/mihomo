package openvpn

import (
	"context"
	"testing"
	"time"
)

func TestOTPUsesOnlyServerAndHandshakeDeadlines(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Minute)
	defer stop()
	for _, method := range []string{"CRV1", "CR_TEXT"} {
		for _, server := range []time.Time{{}, time.Now().Add(10 * time.Second)} {
			want, _ := ctx.Deadline()
			if !server.IsZero() {
				want = server
			}
			x := challengeExchange{handler: func(c context.Context, _ ChallengeRequest) (string, error) {
				if got, ok := c.Deadline(); !ok || !got.Equal(want) {
					t.Errorf("%s deadline %v, want %v", method, got, want)
				}
				return "fixture", nil
			}}
			if _, err := x.ask(ctx, method, "", server); err != nil {
				t.Fatal(err)
			}
		}
	}
}
